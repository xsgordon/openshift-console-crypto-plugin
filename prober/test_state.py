#!/usr/bin/env python3
"""
State-machine tests for the TLS prober sidecar.

Covers the layer behind the http endpoints — the part the pure-logic
selftest cannot reach: scan triggering (self-start, cooldown,
rerun-chaining), error classification, and the JSON payload contract
shared with the TypeScript TlsProbeStatus interface.

Runs an in-process ThreadingHTTPServer against the real Handler on an
ephemeral loopback port. No cluster, no TLS, no external subprocesses:
run_scan's collaborators (build_targets, probe_target) are replaced with
deterministic fakes via module attribute patching, which the handler
resolves at call time.

Run standalone:  python3 prober/test_state.py
(Also invoked via: npm run test:probe)
"""

import http.server
import importlib.util
import json
import sys
import threading
import time
import urllib.error
import urllib.request

# Load the prober module from this directory.
_spec = importlib.util.spec_from_file_location(
    "prober", __file__.replace("test_state.py", "prober.py")
)
prober = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(prober)

# Keep the real run_scan: tests monkeypatch prober.run_scan and must be
# able to restore THIS module's function (not a reimported copy, whose
# globals would point at a different module and bypass the fakes).
REAL_RUN_SCAN = prober.run_scan

failures = 0
passed = 0


def check(label, actual, expected=True):
    global failures
    global passed
    ok = actual == expected
    if not ok:
        failures += 1
    else:
        passed += 1
    print(
        f"  {'PASS' if ok else 'FAIL'}  {label}"
        + ("" if ok else f"\n         expected: {expected!r}\n         actual:   {actual!r}")
    )


def reset_state():
    prober.STATE = prober.ScanState()


def start_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), prober.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def get(url, timeout=10):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode())


def main():
    server, base = start_server()

    print("=== payload contract (matches TS TlsProbeStatus) ===")
    reset_state()
    payload = prober.results_payload()
    expected_keys = {
        "status",
        "started",
        "finished",
        "error",
        "targetCount",
        "routesSkipped",
        "pendingRerun",
        "openssl",
        "results",
    }
    check("payload keys exactly match the TS interface", set(payload) == expected_keys)
    check("fresh state is idle", payload["status"], "idle")
    check("fresh state pendingRerun is false", payload["pendingRerun"], False)

    print("=== error classification (no raw exceptions to the UI) ===")
    check(
        "HTTPError -> class with code",
        prober.classify_scan_error(urllib.error.HTTPError(None, 403, "forbidden", None, None)),
        "kubernetes api error (HTTP 403)",
    )
    check(
        "URLError -> unreachable",
        prober.classify_scan_error(urllib.error.URLError("conn refused")),
        "kubernetes api unreachable",
    )
    check(
        "TimeoutError -> timed out",
        prober.classify_scan_error(TimeoutError()),
        "scan timed out",
    )
    check(
        "RuntimeError -> class with type name",
        prober.classify_scan_error(RuntimeError("secret detail")),
        "scan failed (RuntimeError)",
    )

    print("=== self-start: a plain GET on a fresh instance starts a scan ===")
    reset_state()
    calls = {"run_scan": 0}

    def fake_run_scan():
        # Imitate the visible sections of a real scan.
        calls["run_scan"] += 1
        with prober.STATE.lock:
            prober.STATE.running = True
            prober.STATE.started = time.time()
            prober.STATE.targets = [{"id": "service/one"}]
            prober.STATE.results = []
        with prober.STATE.lock:
            prober.STATE.running = False
            prober.STATE.results = [{"verdict": "pq-ready"}]
            prober.STATE.finished = time.time()

    prober.run_scan = fake_run_scan
    status, body = get(f"{base}/results")
    check("plain GET triggered a scan", calls["run_scan"], 1)

    # Second plain GET: already scanned, must NOT restart.
    status, body = get(f"{base}/results")
    check("second plain GET does not restart", calls["run_scan"], 1)
    check("scanned state is complete", body["status"], "complete")

    print("=== cooldown: refresh inside the window is ignored ===")
    reset_state()
    with prober.STATE.lock:
        prober.STATE.finished = time.time() - 5  # seconds ago — inside cooldown
    prober.run_scan = fake_run_scan  # fresh counter not needed; count via calls reset
    calls["run_scan"] = 0
    _, body = get(f"{base}/results?refresh=1")
    check("refresh within cooldown ignored", calls["run_scan"], 0)

    with prober.STATE.lock:
        prober.STATE.finished = time.time() - (prober.MIN_RESCAN_COOLDOWN_S + 5)
    _, body = get(f"{base}/results?refresh=1")
    check("refresh after cooldown starts a scan", calls["run_scan"], 1)

    print("=== rerun chaining: refresh during a running scan is queued, not lost ===")
    reset_state()
    release = threading.Event()
    build_calls = {"n": 0}

    def fake_build_targets():
        build_calls["n"] += 1
        if build_calls["n"] == 1:
            release.wait(10)  # block the first scan until the rerun request lands
        return [{"id": "service/x:443", "kind": "Service", "namespace": "n", "name": "x",
                 "host": "x.n.svc", "sni": "x.n.svc", "port": 443}], False

    def fake_probe_target(t):
        return dict(t, verdict="pq-ready", tls12Accepted=False,
                    tls13Accepted=True, negotiatedGroup="X25519MLKEM768")

    prober.build_targets = fake_build_targets
    prober.probe_target = fake_probe_target
    prober.run_scan = REAL_RUN_SCAN

    t1 = threading.Thread(target=REAL_RUN_SCAN, daemon=True)
    t1.start()
    # Wait until the first scan is running (blocked inside build_targets).
    deadline = time.time() + 5
    while time.time() < deadline:
        with prober.STATE.lock:
            if prober.STATE.running:
                break
        time.sleep(0.05)

    _, body = get(f"{base}/results?refresh=1")
    check("refresh during scan does not restart", build_calls["n"], 1)
    check("refresh during scan reported as pendingRerun", body["pendingRerun"], True)

    release.set()
    t1.join(10)
    # The finally block must chain the queued rerun: second scan runs.
    deadline = time.time() + 10
    while time.time() < deadline and build_calls["n"] < 2:
        time.sleep(0.05)
    check("queued rerun was chained after completion", build_calls["n"], 2)

    # Wait for the CHAINED scan to finish, not merely start: asserting
    # immediately after build #2 begins is a race (status may still be
    # 'running' with empty results).
    deadline = time.time() + 10
    while time.time() < deadline:
        payload = prober.results_payload()
        if (
            build_calls["n"] >= 2
            and payload["status"] == "complete"
            and payload["results"]
        ):
            break
        time.sleep(0.05)

    # NOTE: results_payload() takes STATE.lock itself; read state OUTSIDE
    # the lock or the test self-deadlocks on the non-reentrant Lock.
    with prober.STATE.lock:
        check("rerun flag cleared after chaining", prober.STATE.rerun_requested, False)
    payload = prober.results_payload()
    check("final state complete with results", payload["status"], "complete")
    check(
        "chained scan stored results",
        len(payload["results"]) >= 1,
        True,
    )

    print("=== handler basics ===")
    status, body = get(f"{base}/healthz")
    check("healthz responds ok", (status, body), (200, {"ok": True}))
    status, body = get(f"{base}/nope")
    check("unknown path is 404", status, 404)

    server.shutdown()
    print("")
    if failures:
        print(f"{failures} state test check(s) FAILED")
        sys.exit(1)
    print(f"All prober state-machine checks passed ({passed} checks).")


if __name__ == "__main__":
    main()

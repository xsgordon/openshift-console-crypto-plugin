# Security Review — Crypto Dashboard Plugin

Review performed on the initial scaffold. This document records findings,
mitigations applied, and residual risks.

## Threat Model

The plugin is a **browser-only** OpenShift Console extension. It has:

- **No backend component** — no server-side code, no service account.
- **No outbound network calls** — all data flows through the console's
  authenticated API proxy.
- **No persistent storage** — no database, no localStorage of sensitive data.
- **No user input that reaches the API** — the dashboard is read-only.

The attack surface is limited to:

1. The plugin's JavaScript running in the console's browser context.
2. Data read from the cluster API and rendered in the UI.
3. Third-party dependencies bundled into the plugin.

---

## Findings

### 1. Secret Data Handling — MEDIUM RISK (mitigated)

**Finding:** The `useCertificates` hook watches `Secret` resources of type
`kubernetes.io/tls`. These secrets contain both `tls.crt` (public
certificate chain) and `tls.key` (private key). The private key data is
transmitted to the browser as part of the watch response.

**Mitigation:**
- The code **never reads `tls.key`** — only `tls.crt` is accessed.
- The `TlsSecretResource` TypeScript interface **intentionally excludes
  `tls.key`** from its type definition, so accessing it would be a
  compile-time error.
- Only Secrets of type `kubernetes.io/tls` are processed; all others are
  discarded before parsing.
- The private key data is present in the API response but is not stored,
  displayed, logged, or transmitted anywhere by the plugin code.

**Residual risk:** The browser's JavaScript heap contains the full Secret
object including `tls.key` while the watch is active. This is inherent to
any console plugin that watches Secrets — the console's own certificate
views have the same exposure. The user must already have RBAC access to
read these secrets.

**Recommendation:** In Phase 2, consider whether a backend proxy component
that strips `tls.key` before sending data to the browser would be
worthwhile for defense-in-depth. For the MVP, the current approach matches
what the console itself does.

### 2. Certificate Parsing of Untrusted Data — LOW RISK (mitigated)

**Finding:** The `@peculiar/x509` library parses ASN.1/DER data from
cluster secrets. While these secrets are managed by the cluster (not user
input), a compromised or malformed certificate could contain crafted ASN.1
payloads.

**Mitigation:**
- Each certificate parse is wrapped in `try/catch` with a `console.warn`.
- A malformed certificate is skipped; it does not crash the dashboard or
  prevent other certificates from being displayed.
- The library runs in the browser sandbox with no access to system
  resources.
- The parsed data (subject, issuer, algorithm names) is rendered as text
  in PatternFly components, which handle HTML escaping.

**Residual risk:** A specially crafted certificate could potentially trigger
a DoS via CPU-intensive ASN.1 parsing. This is mitigated by:
- The browser's execution model (the tab becomes unresponsive, not the
  cluster).
- A hard cap of 20 PEM blocks per Secret (`MAX_PEM_BLOCKS` in
  `certParser.ts`), preventing abnormally large bundles from stalling
  the UI.
- A defensive `try/catch` around the `atob()` base64 decode, so
  invalid base64 is logged and skipped rather than throwing.

### 3. Cross-Site Scripting (XSS) — LOW RISK (mitigated)

**Finding:** Certificate subjects, issuers, and algorithm names from the
cluster API are rendered in the UI. These could theoretically contain
HTML/script payloads if a certificate were maliciously crafted.

**Mitigation:**
- React's JSX rendering escapes all string values by default.
- PatternFly components (`Label`, `Td`, etc.) do not use
  `dangerouslySetInnerHTML`.
- No `innerHTML` or equivalent is used anywhere in the codebase.

**Residual risk:** None for the current implementation. Future changes must
maintain this discipline.

### 4. Dependency Supply Chain — LOW RISK (accepted)

**Finding:** The plugin depends on:
- `@peculiar/x509` — well-maintained X.509 library
- `@openshift-console/dynamic-plugin-sdk` — Red Hat maintained
- `@patternfly/*` — Red Hat maintained
- Standard build tooling (webpack, typescript, eslint)

**Mitigation:**
- All runtime dependencies are from known publishers.
- `@peculiar/x509` is the only non-Red-Hat runtime dependency; it has no
  native modules and runs entirely in JavaScript.
- Dependencies are pinned in `package.json` with caret ranges.
- `npm audit` should be run as part of CI.

**Recommendation:** Add `npm audit` to the CI pipeline. Consider
vendoring `@peculiar/x509` if supply chain policy requires it.

### 5. RBAC — Design Consideration (no code issue)

**Finding:** The plugin documentation lists the RBAC requirements correctly.
The plugin runs with the logged-in user's credentials and cannot access
resources the user cannot see.

**Note:** A user who can read Secrets in `openshift-config`,
`openshift-ingress`, etc. can already see the private keys through the
console's built-in Secret viewer. This plugin does not expand the user's
access surface.

### 6. Serving Infrastructure — LOW RISK (hardened)

**Finding:** The plugin is served via nginx with TLS using OpenShift's
service serving certificates. The initial nginx config relied on default
protocol/cipher selection — inadequate for a crypto-focused dashboard.

**Mitigation (hardened):**
- TLS is mandatory (port 9443, SSL only).
- **Explicit TLS hardening:** `ssl_protocols TLSv1.2 TLSv1.3` with a
  curated AEAD-only cipher list; `ssl_prefer_server_ciphers on`;
  session tickets disabled.
- **Security headers:** `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`,
  `Content-Security-Policy` restricting scripts and styles to `'self'`.
- **Dotfile blocking:** `location ~ /\.` returns 404.
- The serving certificate is auto-generated by OpenShift's service CA.
- The nginx config does not enable directory listing or server tokens.
- The container runs as non-root (UID 1001).

---

## Summary

| # | Finding | Severity | Status |
|---|---------|----------|--------|
| 1 | Secret `tls.key` in browser heap | Medium | Mitigated — never read; matches console pattern |
| 2 | ASN.1 parsing of untrusted certs | Low | Mitigated — try/catch, browser sandbox |
| 3 | XSS via cert metadata | Low | Mitigated — React auto-escaping |
| 4 | Dependency supply chain | Low | Accepted — known publishers, audit recommended |
| 5 | RBAC scope | Info | By design — no elevation |
| 6 | Serving infrastructure | Low | Hardened — explicit TLS 1.2+, AEAD ciphers, CSP headers |

**Overall assessment:** The plugin's security posture is appropriate for an
MVP console plugin. The read-only, browser-only architecture limits the
attack surface significantly. The main residual risk (Secret data in
browser heap) is inherent to the console plugin model and matches the
console's own behavior.

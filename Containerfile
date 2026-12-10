# Stage 1: Build the plugin
# Digest-pinned bases (review finding L1): floating tags caused supplier
# drift; date tags sorted alphanumerically in the registry API led to a
# stale pick on the first attempt (an OpenSSL without ML-KEM crashed
# nginx at startup). Digests are immutable and resolve to exactly what
# :latest pointed at when this pin was made (2026-12-09).
FROM registry.access.redhat.com/ubi9/nodejs-20@sha256:74cc7b1d13592b1e425074f434b90e470ab209da85fd1fdb8e6e9e4cabaec51a AS build

USER 0

WORKDIR /opt/app-root/src

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --ignore-scripts; else npm install --ignore-scripts; fi

COPY tsconfig.json webpack.config.js console-extensions.json ./
COPY src/ src/

RUN npm run build

# Stage 2: Serve with nginx on the same minimal base as the prober.
#
# The distro nginx package from ubi-9-appstream-rpms (1.20.1) pulls
# openssl 3.5.10 from baseos — ML-KEM capable, so the X25519MLKEM768
# ssl_ecdh_curve offer in nginx.conf still works. Trade-off vs the
# curated nginx-124 image (review finding L1): the base digest is
# pinned but the microdnf layer resolves at BUILD time, so rebuilds
# can pick up new repo content. Backstop: the cluster smoke suite's
# dogfood check (pq-ready + X25519MLKEM768) fails any image whose
# OpenSSL has lost/regressed the hybrid group, and nginx itself
# refuses to start with a config it cannot honor.
#
# /var/lib/nginx (proxy temp) ships as nginx:root 0770, writable by
# uid 1001 via its gid-0 group; /var/log/nginx is chowned for the
# compiled default paths, though the config logs to /dev/std{out,err}.
# The pid file must live outside /run — OpenShift mounts a fresh
# root-owned tmpfs there, so nginx.conf sets pid /tmp/nginx.pid.
FROM registry.access.redhat.com/ubi9/ubi-minimal@sha256:969c614c9128a36df6652a1b2a4e8cd20f3bb8ee0e95b4a2942389d374e82d74

USER 0

RUN microdnf install -y nginx \
    && chown -R 1001:0 /var/log/nginx \
    && microdnf clean all

COPY --from=build /opt/app-root/src/dist /usr/share/nginx/html

# The nginx config is mounted via ConfigMap at deploy time.
# A default is included for local testing.
COPY deploy/nginx.conf /etc/nginx/nginx.conf

USER 1001

EXPOSE 9443

CMD ["nginx", "-g", "daemon off;"]

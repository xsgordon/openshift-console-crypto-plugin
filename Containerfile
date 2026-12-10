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

# Stage 2: Serve with nginx
FROM registry.access.redhat.com/ubi9/nginx-124@sha256:b14b654f91fbb9343805419f8c22c5840ddc6e7956c1fbd92a02b42831da8aae

COPY --from=build /opt/app-root/src/dist /usr/share/nginx/html

# The nginx config is mounted via ConfigMap at deploy time.
# A default is included for local testing.
COPY deploy/nginx.conf /etc/nginx/nginx.conf

USER 1001

EXPOSE 9443

CMD ["nginx", "-g", "daemon off;"]

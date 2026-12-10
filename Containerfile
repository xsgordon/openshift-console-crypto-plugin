# Stage 1: Build the plugin
# Pinned date-stamped tags (review: floating :latest base tags cause
# supplier drift between rebuilds of the same version).
FROM registry.access.redhat.com/ubi9/nodejs-20:1-1758500456 AS build

USER 0

WORKDIR /opt/app-root/src

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --ignore-scripts; else npm install --ignore-scripts; fi

COPY tsconfig.json webpack.config.js console-extensions.json ./
COPY src/ src/

RUN npm run build

# Stage 2: Serve with nginx
FROM registry.access.redhat.com/ubi9/nginx-124:1-1756913337

COPY --from=build /opt/app-root/src/dist /usr/share/nginx/html

# The nginx config is mounted via ConfigMap at deploy time.
# A default is included for local testing.
COPY deploy/nginx.conf /etc/nginx/nginx.conf

USER 1001

EXPOSE 9443

CMD ["nginx", "-g", "daemon off;"]

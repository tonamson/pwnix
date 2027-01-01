# web-dev.Dockerfile — dev/build base image for the Next.js frontend.
#
# node_modules (including the musl-native lightningcss binary that Tailwind v4
# pulls in) is installed at BUILD time inside this alpine/musl image and baked
# into the image layer. The running container never reads node_modules from a
# host bind mount or a persisted named volume, so it cannot hit the
#   Cannot find module '../lightningcss.linux-x64-musl.node'
# OS-mismatch that happens when a macOS or Windows host node_modules (or a
# stale volume from an earlier partial install) leaks into the container.
# Build and run are identical on Windows and macOS hosts.
FROM node:26-alpine@sha256:01355dab29982267565decbea1a3aa4a033dc5ab3452ad4df1fe412562b4bbbf
WORKDIR /src/web
# Only the manifests, so the npm ci layer caches until deps actually change.
COPY web/package.json web/package-lock.json ./
RUN npm ci
# Source is bind-mounted at runtime; node_modules stays from this layer via an
# anonymous volume overlay declared in compose.yaml.
CMD ["tail", "-f", "/dev/null"]

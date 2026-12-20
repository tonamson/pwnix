# Pinned Playwright browser image matching @playwright/test 1.66.1.
# Base image digest recorded from `docker pull mcr.microsoft.com/playwright:v1.66.1-noble`
# on 2026-12-18 (docker image inspect RepoDigests).
FROM mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199

WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

ENV PWNIX_WEB_BROWSER_SMOKE=""
CMD ["npm", "run", "test:browser"]

# SPDX-License-Identifier: Apache-2.0
# J-Airlock hardened offline multi-stage container image (Apache-2.0).
# Air-gapped mirrors may override NODE_BASE_IMAGE with a verified local Node 22 Debian slim digest.
ARG NODE_BASE_IMAGE=node:22.24.0-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298

FROM ${NODE_BASE_IMAGE} AS builder

ARG PNPM_VERSION="11.9.0"
ARG INSTALL_OPTIONAL="false"
ARG PNPM_TGZ=""
ARG PNPM_STORE_TAR=""

WORKDIR /src

# Workspace manifests and package sources required for offline/locked build.
COPY .npmrc package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json LICENSE NOTICE ./
COPY packages/airlock/package.json packages/airlock/tsconfig.json packages/airlock/tsconfig.build.json packages/airlock/README.md packages/airlock/LICENSE packages/airlock/NOTICE ./packages/airlock/
COPY packages/airlock/src ./packages/airlock/src
COPY packages/airlock/scripts ./packages/airlock/scripts
COPY packages/airlock/assets ./packages/airlock/assets
COPY packages/airlock-ui/package.json packages/airlock-ui/tsconfig.json packages/airlock-ui/tsconfig.build.json packages/airlock-ui/README.md packages/airlock-ui/LICENSE packages/airlock-ui/NOTICE ./packages/airlock-ui/
COPY packages/airlock-ui/src ./packages/airlock-ui/src
COPY packages/airlock-ui/scripts ./packages/airlock-ui/scripts
COPY packages/airlock-ui/assets ./packages/airlock-ui/assets
COPY packages/airlock-cli/package.json packages/airlock-cli/tsconfig.json packages/airlock-cli/tsconfig.build.json packages/airlock-cli/README.md packages/airlock-cli/LICENSE packages/airlock-cli/NOTICE ./packages/airlock-cli/
COPY packages/airlock-cli/src ./packages/airlock-cli/src
COPY packages/airlock-cli/scripts ./packages/airlock-cli/scripts

# Optional offline vendor staging (defaults fall back to LICENSE/NOTICE when unset).
COPY ${PNPM_TGZ:-LICENSE} ${PNPM_STORE_TAR:-NOTICE} /tmp/offline-vendor/

RUN set -eu; \
  OPTIONAL_FLAG="--no-optional"; \
  if [ "${INSTALL_OPTIONAL}" = "true" ]; then \
    OPTIONAL_FLAG=""; \
  fi; \
  if [ -n "${PNPM_TGZ}" ] || [ -n "${PNPM_STORE_TAR}" ]; then \
    if [ -z "${PNPM_TGZ}" ] || [ -z "${PNPM_STORE_TAR}" ]; then \
      echo "ERR_OFFLINE_ARGS_INCOMPLETE: Set both PNPM_TGZ and PNPM_STORE_TAR for offline builds." >&2; \
      exit 1; \
    fi; \
    PNPM_ARCHIVE="/tmp/offline-vendor/$(basename "${PNPM_TGZ}")"; \
    STORE_ARCHIVE="/tmp/offline-vendor/$(basename "${PNPM_STORE_TAR}")"; \
    mkdir -p /tmp/pnpm-bin /tmp/pnpm-store; \
    tar -xf "${PNPM_ARCHIVE}" --strip-components=1 -C /tmp/pnpm-bin; \
    tar -xf "${STORE_ARCHIVE}" -C /tmp/pnpm-store; \
    STORE_DIR="/tmp/pnpm-store"; \
    if [ -d /tmp/pnpm-store/v11 ]; then \
      STORE_DIR="/tmp/pnpm-store/v11"; \
    fi; \
    PNPM="node /tmp/pnpm-bin/bin/pnpm.mjs"; \
    ln -sf /tmp/pnpm-bin/bin/pnpm.mjs /usr/local/bin/pnpm; \
    ${PNPM} install --store-dir "${STORE_DIR}" --offline --frozen-lockfile --ignore-scripts --trust-lockfile ${OPTIONAL_FLAG}; \
    ${PNPM} run build; \
    CI=true ${PNPM} install --store-dir "${STORE_DIR}" --offline --prod --frozen-lockfile --ignore-scripts --trust-lockfile ${OPTIONAL_FLAG}; \
    rm -f /usr/local/bin/pnpm; \
  else \
    npm install -g --ignore-scripts "pnpm@${PNPM_VERSION}"; \
    pnpm install --frozen-lockfile --ignore-scripts ${OPTIONAL_FLAG}; \
    pnpm run build; \
    CI=true pnpm install --prod --frozen-lockfile --ignore-scripts ${OPTIONAL_FLAG}; \
  fi; \
  mkdir -p /src/packages/airlock/node_modules/@j-tech-sa /src/packages/airlock-ui/node_modules/@j-tech-sa; \
  for p in decision decision-taac sigma taac taac-http taac-mcp decision-llama; do \
    src_link="/src/packages/airlock-cli/node_modules/@j-tech-sa/${p}"; \
    if [ -L "${src_link}" ]; then \
      ln -snf "$(readlink "${src_link}")" "/src/packages/airlock/node_modules/@j-tech-sa/${p}"; \
    fi; \
  done; \
  for p in airlock taac taac-http taac-ui; do \
    src_link="/src/packages/airlock-cli/node_modules/@j-tech-sa/${p}"; \
    if [ -L "${src_link}" ]; then \
      ln -snf "$(readlink "${src_link}")" "/src/packages/airlock-ui/node_modules/@j-tech-sa/${p}"; \
    fi; \
  done; \
  rm -rf /src/node_modules/.pnpm/typescript@* /src/node_modules/.pnpm/@types+node@* /src/node_modules/.pnpm/undici-types@* \
         /src/node_modules/@types /src/node_modules/typescript /src/node_modules/.bin \
         /src/packages/*/node_modules/@types /src/packages/*/node_modules/typescript /src/packages/*/node_modules/.bin; \
  find /src -type f -name '*.map' -delete; \
  rm -rf /tmp/offline-vendor /tmp/pnpm-bin /tmp/pnpm-store

FROM ${NODE_BASE_IMAGE} AS runtime

LABEL org.opencontainers.image.title="J-Airlock" \
      org.opencontainers.image.description="Sovereign Apache-2.0 Bidirectional AI Operations Airlock (zero-WAN default)" \
      org.opencontainers.image.vendor="J-Tech" \
      org.opencontainers.image.source="https://github.com/J-Tech-sa/J-Airlock" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV NODE_ENV=production \
    NO_PROXY=* \
    no_proxy=* \
    J_AIRLOCK_AIRGAP_LOCK=1

RUN set -eu; \
  groupadd --system --gid 10001 jairlock; \
  useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin jairlock; \
  mkdir -p /app/packages/airlock /app/packages/airlock-ui /app/packages/airlock-cli \
           /var/lib/j-airlock/state /var/lib/j-airlock/flight; \
  chown -R root:root /app; \
  chmod 0755 /app /app/packages /app/packages/airlock /app/packages/airlock-ui /app/packages/airlock-cli; \
  chown -R 10001:10001 /var/lib/j-airlock; \
  chmod 0750 /var/lib/j-airlock /var/lib/j-airlock/state /var/lib/j-airlock/flight; \
  rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
         /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
         /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn*

WORKDIR /app

COPY --from=builder --chown=root:root /src/package.json /src/LICENSE /src/NOTICE ./
COPY --from=builder --chown=root:root /src/node_modules ./node_modules

COPY --from=builder --chown=root:root /src/packages/airlock/package.json /src/packages/airlock/LICENSE /src/packages/airlock/NOTICE /src/packages/airlock/README.md ./packages/airlock/
COPY --from=builder --chown=root:root /src/packages/airlock/dist ./packages/airlock/dist
COPY --from=builder --chown=root:root /src/packages/airlock/assets ./packages/airlock/assets
COPY --from=builder --chown=root:root /src/packages/airlock/node_modules ./packages/airlock/node_modules

COPY --from=builder --chown=root:root /src/packages/airlock-ui/package.json /src/packages/airlock-ui/LICENSE /src/packages/airlock-ui/NOTICE /src/packages/airlock-ui/README.md ./packages/airlock-ui/
COPY --from=builder --chown=root:root /src/packages/airlock-ui/dist ./packages/airlock-ui/dist
COPY --from=builder --chown=root:root /src/packages/airlock-ui/assets ./packages/airlock-ui/assets
COPY --from=builder --chown=root:root /src/packages/airlock-ui/node_modules ./packages/airlock-ui/node_modules

COPY --from=builder --chown=root:root /src/packages/airlock-cli/package.json /src/packages/airlock-cli/LICENSE /src/packages/airlock-cli/NOTICE /src/packages/airlock-cli/README.md ./packages/airlock-cli/
COPY --from=builder --chown=root:root /src/packages/airlock-cli/dist ./packages/airlock-cli/dist
COPY --from=builder --chown=root:root /src/packages/airlock-cli/node_modules ./packages/airlock-cli/node_modules

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "/app/packages/airlock-cli/dist/cli-bin.js", "doctor", "--json"]

ENTRYPOINT ["node", "/app/packages/airlock-cli/dist/cli-bin.js"]
CMD ["--help"]

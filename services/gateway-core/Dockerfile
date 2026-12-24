# Stage 1: Build Stage
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS builder

WORKDIR /usr/src/app

COPY package*.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src/ ./src/

RUN npm run build

# Stage 2: Production Runner (non-root, no global npm/npx/corepack/yarn)
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS runner

WORKDIR /usr/src/app

ENV NODE_ENV=production

COPY --chown=node:node package*.json ./
RUN apk upgrade --no-cache \
 && npm ci --omit=dev \
 && chown -R node:node /usr/src/app/node_modules \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg /root/.npm

COPY --from=builder --chown=node:node /usr/src/app/dist ./dist

USER node

EXPOSE 8080

CMD ["node", "dist/index.js"]

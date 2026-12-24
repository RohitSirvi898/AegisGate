# Stage 1: Build Stage
FROM node:22-alpine AS builder

WORKDIR /usr/src/app

COPY package*.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src/ ./src/

RUN npm run build

# Stage 2: Production Runner (non-root)
FROM node:22-alpine AS runner

WORKDIR /usr/src/app

ENV NODE_ENV=production

COPY --chown=node:node package*.json ./
RUN npm ci --omit=dev && chown -R node:node /usr/src/app/node_modules

COPY --from=builder --chown=node:node /usr/src/app/dist ./dist

USER node

EXPOSE 8080

CMD ["node", "dist/index.js"]

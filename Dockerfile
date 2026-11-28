# One image for the three services (pick one with the command), and a tools
# image that adds Java and the Kafka distribution for provisioning.
#
#   docker build --target runtime -t custody .
#   docker build --target tools   -t custody-tools .

FROM node:24-bookworm-slim AS base
RUN npm install --global pnpm@12.23.0
WORKDIR /app

# ---------------------------------------------------------------- build
FROM base AS build
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/envelope/package.json packages/envelope/
COPY packages/platform/package.json packages/platform/
COPY apps/ingest/package.json apps/ingest/
COPY apps/detector/package.json apps/detector/
COPY apps/console/package.json apps/console/
COPY apps/web/package.json apps/web/
COPY tools/package.json tools/
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

# ---------------------------------------------------------------- runtime
FROM base AS runtime
ENV NODE_ENV=production HOST=0.0.0.0 LOG_FORMAT=json SECRETS_DIR=/run/secrets
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/envelope/package.json packages/envelope/
COPY packages/platform/package.json packages/platform/
COPY apps/ingest/package.json apps/ingest/
COPY apps/detector/package.json apps/detector/
COPY apps/console/package.json apps/console/
COPY apps/web/package.json apps/web/
COPY tools/package.json tools/
RUN pnpm install --frozen-lockfile --prod && pnpm store prune
COPY --from=build /app/packages/envelope/dist packages/envelope/dist
COPY --from=build /app/packages/platform/dist packages/platform/dist
COPY --from=build /app/apps/ingest/dist apps/ingest/dist
COPY --from=build /app/apps/detector/dist apps/detector/dist
COPY --from=build /app/apps/console/dist apps/console/dist
COPY --from=build /app/apps/web/dist apps/web/dist
COPY tools/*.ts tools/
COPY infra infra
USER node
CMD ["node", "apps/console/dist/main.js"]

# ---------------------------------------------------------------- tools
FROM runtime AS tools
COPY --from=eclipse-temurin:21-jre /opt/java/openjdk /opt/java/openjdk
COPY --from=apache/kafka:4.4.0 /opt/kafka /opt/kafka
ENV JAVA_HOME=/opt/java/openjdk KAFKA_HOME=/opt/kafka
CMD ["node", "tools/provision.ts"]

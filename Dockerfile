# check=skip=SecretsUsedInArgOrEnv
# Builds the stdio server from source and runs it. Glama builds this file to
# start the server and list its tools; `npx -y @ismalicious/mcp-server` stays
# the documented way to run it anywhere else.

# Pinned to the multi-platform index digest (not one architecture's manifest,
# which would break a non-amd64 build). Dependabot proposes the next one
# (.github/dependabot.yml).
FROM node:26-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5 AS build
WORKDIR /app
COPY package.json package-lock.json* tsconfig.json tsup.config.ts ./
# In the isMalicious monorepo this tsconfig extends a workspace-only config
# that package.json lists as a devDependency; the public repository has
# neither. Dropping both is a no-op there and lets this file build either copy.
# The public repository ships a package-lock.json: `npm ci` installs exactly
# that, where `npm install` may rewrite it and pull versions it does not lock.
# The monorepo copy has no npm lock and keeps `npm install`.
RUN npm pkg delete 'devDependencies.@ismalicious/typescript-config' \
  && sed -i '/"extends"/d' tsconfig.json \
  && if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; \
     else npm install --no-audit --no-fund; fi
COPY src ./src
RUN npm run build

# The server has no runtime dependencies: dist/ and package.json are enough.
FROM node:26-alpine@sha256:6bd9ab43c0ec0190ca7b2d193906cb8b7edf6e7f4afa43ddeccd6452710bffb5
ENV NODE_ENV=production
# A placeholder key pair, not a secret (hence the check skipped on line 1): the
# image starts in keyed mode and `tools/list` returns every tool, where no key
# would offer only bootstrap_key. Listing tools makes no network call; calling
# one with this pair gets the API's 401. Pass a real pair with `-e`, or set
# both empty for bootstrap mode. The connection warm-up that follows
# `initialize` when a key is set is off here: the pair is a placeholder, and
# a registry listing tools has no use for a warm socket.
ENV ISMALICIOUS_API_KEY=placeholder \
    ISMALICIOUS_API_SECRET=placeholder \
    ISMALICIOUS_PREWARM=0
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/dist ./dist
USER node
CMD ["node", "dist/index.js"]

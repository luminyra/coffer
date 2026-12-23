# The console as an nginx image. WARD_ISSUER is ward's issuer, where
# operators sign in, COFFER_CONSOLE_APP the ID of the console's app there,
# which is the app that the agents belong to, and COFFER_SERVER where
# coffer's API is: an address, or / for the console's own origin behind
# one reverse proxy. Build from this directory:
#
#	docker build -t coffer-console .
#	docker run -p 8080:80 -e WARD_ISSUER=https://auth.example.com \
#	  -e COFFER_CONSOLE_APP=... -e COFFER_SERVER=https://coffer.example.com coffer-console
FROM node:24-alpine AS build
WORKDIR /src
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY patches ./patches
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM nginx:1.29-alpine
COPY deploy/nginx.conf.template /etc/nginx/templates/default.conf.template
COPY deploy/config.envsh /docker-entrypoint.d/10-coffer-config.envsh
COPY --from=build /src/dist /usr/share/nginx/html

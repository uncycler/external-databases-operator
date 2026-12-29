# MySQL or MariaDB with stand-ins for the plugins of Amazon RDS and Azure. Only for tests.
ARG BASE
FROM alpine:3.24 AS build
RUN apk add --no-cache gcc musl-dev
COPY cloudauth.c /
RUN gcc -shared -fPIC -nostdlib -O1 -o /mysql.so /cloudauth.c && gcc -shared -fPIC -nostdlib -O1 -DMARIADB -o /mariadb.so /cloudauth.c

FROM ${BASE}
ARG PLUGINS
ARG FLAVOR
COPY --from=build /${FLAVOR}.so ${PLUGINS}/cloudauth.so

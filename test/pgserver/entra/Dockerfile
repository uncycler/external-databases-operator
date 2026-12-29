# PostgreSQL with a stand-in for what Azure has for Microsoft Entra ID. Only for tests.
ARG BASE
FROM ${BASE}
RUN apk add --no-cache gcc musl-dev
COPY pgaadauth.c /
RUN gcc -shared -fPIC -I"$(pg_config --includedir-server)" -o "$(pg_config --pkglibdir)/pgaadauth.so" /pgaadauth.c

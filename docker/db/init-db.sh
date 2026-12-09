#!/bin/sh
# Creates the platform database and one least-privilege role per component. Runs on the first
# start of the postgres container (docker-entrypoint-initdb.d) and in CI.
#
#   platform_owner  owns the schemas and runs the migrations (DDL, policies, seed data)
#   gateway_app     the gateway: schema gw only; audit rows can be added and read, never changed
#   helpdesk_app    the helpdesk MCP server: schema helpdesk only, row-level security per tenant
#   kb_app          the knowledge-base MCP server: schema kb only, read-only, per tenant
set -eu

: "${PLATFORM_OWNER_PASSWORD:?}" "${GATEWAY_DB_PASSWORD:?}" "${HELPDESK_DB_PASSWORD:?}" "${KB_DB_PASSWORD:?}"

psql_admin() { psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" "$@"; }

psql_admin -d postgres \
  -v owner_pw="$PLATFORM_OWNER_PASSWORD" -v gw_pw="$GATEWAY_DB_PASSWORD" \
  -v hd_pw="$HELPDESK_DB_PASSWORD" -v kb_pw="$KB_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE platform_owner LOGIN PASSWORD %L', :'owner_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'platform_owner') \gexec
SELECT format('CREATE ROLE gateway_app LOGIN PASSWORD %L', :'gw_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_app') \gexec
SELECT format('CREATE ROLE helpdesk_app LOGIN PASSWORD %L', :'hd_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'helpdesk_app') \gexec
SELECT format('CREATE ROLE kb_app LOGIN PASSWORD %L', :'kb_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kb_app') \gexec
SQL

for db in platform ${PLATFORM_EXTRA_DATABASES:-}; do
  psql_admin -d postgres -tc "SELECT 1 FROM pg_database WHERE datname = '$db'" | grep -q 1 \
    || psql_admin -d postgres -c "CREATE DATABASE \"$db\""
  psql_admin -d "$db" \
    -c "REVOKE ALL ON DATABASE \"$db\" FROM PUBLIC" \
    -c "REVOKE ALL ON SCHEMA public FROM PUBLIC" \
    -c "GRANT CONNECT ON DATABASE \"$db\" TO platform_owner, gateway_app, helpdesk_app, kb_app" \
    -c "CREATE SCHEMA IF NOT EXISTS gw AUTHORIZATION platform_owner" \
    -c "CREATE SCHEMA IF NOT EXISTS helpdesk AUTHORIZATION platform_owner" \
    -c "CREATE SCHEMA IF NOT EXISTS kb AUTHORIZATION platform_owner" \
    -c "GRANT USAGE ON SCHEMA gw TO gateway_app" \
    -c "GRANT USAGE ON SCHEMA helpdesk TO helpdesk_app" \
    -c "GRANT USAGE ON SCHEMA kb TO kb_app"
done
# Keycloak keeps its own data in its own database, with its own role.
if [ -n "${KEYCLOAK_DB_PASSWORD:-}" ]; then
  psql_admin -d postgres -v kc_pw="$KEYCLOAK_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE keycloak LOGIN PASSWORD %L', :'kc_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'keycloak') \gexec
SQL
  psql_admin -d postgres -tc "SELECT 1 FROM pg_database WHERE datname = 'keycloak'" | grep -q 1 \
    || psql_admin -d postgres -c "CREATE DATABASE keycloak OWNER keycloak"
  psql_admin -d keycloak -c "REVOKE ALL ON DATABASE keycloak FROM PUBLIC"
fi
for role in gateway_app helpdesk_app kb_app; do
  psql_admin -d postgres -c "ALTER ROLE $role SET statement_timeout = '10s'"
done

#!/usr/bin/env bash
# Throwaway PostgreSQL and MySQL servers with every login the integration tests need.
# Used by CI (.github/workflows/ci.yml); works on any machine with Docker and bash.
#
#   tests/start_test_databases.sh <env-file>
#
# Appends the TEST_* settings to <env-file>. Passwords are random, never printed, and only
# valid for these containers, which listen on 127.0.0.1 and keep their data in memory.
# Remove them with: docker rm -f dpdpa-test-postgres dpdpa-test-mysql
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: leave container paths alone

env_file=${1:?usage: start_test_databases.sh <env-file>}
pg_port=${DPDPA_TEST_PG_PORT:-55432}
mysql_port=${DPDPA_TEST_MYSQL_PORT:-53306}
secret() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }

POSTGRES_PASSWORD=$(secret) MYSQL_ROOT_PASSWORD=$(secret)
export POSTGRES_PASSWORD MYSQL_ROOT_PASSWORD
owner=$(secret) reader=$(secret) mysql_owner=$(secret) mysql_reader=$(secret)

docker run -d --name dpdpa-test-postgres -e POSTGRES_PASSWORD \
  --tmpfs /var/lib/postgresql -p "127.0.0.1:$pg_port:5432" postgres:18-alpine >/dev/null
docker run -d --name dpdpa-test-mysql -e MYSQL_ROOT_PASSWORD -e MYSQL_DATABASE=sampler_test \
  --tmpfs /var/lib/mysql -p "127.0.0.1:$mysql_port:3306" mysql:8.4 >/dev/null

# Both images first run a temporary server for their own set-up, without TCP. Asking over
# TCP therefore waits for the real one.
wait_for() {
  for _ in $(seq 90); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "database did not start: $2 $3" >&2
  return 1
}
psql=(docker exec -i dpdpa-test-postgres psql -v ON_ERROR_STOP=1 -qX -h 127.0.0.1 -U postgres)
# shellcheck disable=SC2016 # the variable is expanded inside the container
mysql=(docker exec -i dpdpa-test-mysql sh -c 'MYSQL_PWD=$MYSQL_ROOT_PASSWORD exec mysql -h 127.0.0.1 -u root')
wait_for docker exec dpdpa-test-postgres pg_isready -h 127.0.0.1 -U postgres
wait_for "${mysql[@]}" </dev/null

# The test login owns the throwaway databases; it is no superuser. It is a member of the
# three production logins, so that the tests can take on their rights.
"${psql[@]}" <<SQL
CREATE ROLE dpdpa_owner LOGIN;
CREATE ROLE dpdpa_app LOGIN;
CREATE ROLE dpdpa_ops LOGIN;
CREATE ROLE dpdpa_test LOGIN CREATEDB PASSWORD '$owner';
GRANT dpdpa_owner, dpdpa_app, dpdpa_ops TO dpdpa_test;
CREATE ROLE dpdpa_test_reader LOGIN PASSWORD '$reader';
SQL
"${mysql[@]}" <<SQL
CREATE USER 'scanner'@'%' IDENTIFIED BY '$mysql_owner';
GRANT ALL ON sampler_test.* TO 'scanner'@'%';
CREATE USER 'scanner_reader'@'%' IDENTIFIED BY '$mysql_reader';
GRANT SELECT, SHOW VIEW ON sampler_test.* TO 'scanner_reader'@'%';
SQL

if [ "${GITHUB_ACTIONS:-}" = true ]; then
  for value in "$owner" "$reader" "$mysql_owner" "$mysql_reader"; do echo "::add-mask::$value"; done
fi
cat >>"$env_file" <<ENV
DPDPA_REQUIRE_DB_ROLES=1
TEST_DATABASE_URL=postgresql+psycopg://dpdpa_test:$owner@127.0.0.1:$pg_port/discovery_test
TEST_SOURCE_DATABASE_URL=postgresql+psycopg://dpdpa_test_reader:$reader@127.0.0.1:$pg_port/discovery_test
TEST_MYSQL_URL=mysql+pymysql://scanner:$mysql_owner@127.0.0.1:$mysql_port/sampler_test
TEST_SOURCE_MYSQL_URL=mysql+pymysql://scanner_reader:$mysql_reader@127.0.0.1:$mysql_port/sampler_test
ENV
echo "test databases ready"

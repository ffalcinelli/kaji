#!/usr/bin/env bash
# Verifies `kaji migrate` against Keycloak's own in-place upgrade:
#
#   1. creates the realm of tests/fixtures/migration/realm.json on Keycloak FROM (PostgreSQL),
#   2. exports it with `kaji inspect`,
#   3. upgrades the same database to Keycloak TO (Keycloak migrates the realm),
#   4. checks that `kaji plan` refuses the old workspace when migration rules apply,
#   5. runs `kaji migrate` and expects `kaji drift` to report no change.
#
# Usage: scripts/migration-check.sh FROM TO     (e.g. 24.0 26.8.2)
# Env:   KAJI (binary, default target/debug/kaji), KAJI_MIG_PORT (default 8300)
set -euo pipefail

FROM=${1:?usage: $0 FROM TO}
TO=${2:?usage: $0 FROM TO}
KAJI=${KAJI:-target/debug/kaji}
PORT=${KAJI_MIG_PORT:-8300}
URL="http://localhost:$PORT"
FIXTURE="$(dirname "$0")/../tests/fixtures/migration/realm.json"
WORK=$(mktemp -d)

cleanup() {
  docker rm -f kaji-mig-kc kaji-mig-db >/dev/null 2>&1 || true
  docker network rm kaji-mig-net >/dev/null 2>&1 || true
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then rm -rf -- "$WORK"; fi
}
trap cleanup EXIT

docker network create kaji-mig-net >/dev/null
docker run -d --name kaji-mig-db --network kaji-mig-net \
  -e POSTGRES_USER=kc -e POSTGRES_PASSWORD=kc -e POSTGRES_DB=kc postgres:16-alpine >/dev/null
until docker exec kaji-mig-db pg_isready -U kc >/dev/null 2>&1; do sleep 1; done

start_keycloak() {
  docker rm -f kaji-mig-kc >/dev/null 2>&1 || true
  # KEYCLOAK_ADMIN* is read by Keycloak 24-25, KC_BOOTSTRAP_ADMIN_* by 26+.
  docker run -d --name kaji-mig-kc --network kaji-mig-net -p "$PORT:8080" \
    -e KC_DB=postgres -e KC_DB_URL=jdbc:postgresql://kaji-mig-db/kc \
    -e KC_DB_USERNAME=kc -e KC_DB_PASSWORD=kc \
    -e KEYCLOAK_ADMIN=admin -e KEYCLOAK_ADMIN_PASSWORD=admin \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
    "quay.io/keycloak/keycloak:$1" start-dev >/dev/null
  for _ in $(seq 1 100); do
    if curl -fs -o /dev/null "$URL/realms/master"; then return 0; fi
    sleep 3
  done
  docker logs kaji-mig-kc | tail -50
  echo "Keycloak $1 did not start" >&2
  return 1
}

export KEYCLOAK_USER=admin KEYCLOAK_PASSWORD=admin
WS="$WORK/workspace"

echo "== Keycloak $FROM: create the realm and export it"
start_keycloak "$FROM"
TOKEN=$(curl -fsS -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password \
  "$URL/realms/master/protocol/openid-connect/token" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -fsS -o /dev/null -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  --data "@$FIXTURE" "$URL/admin/realms"
"$KAJI" inspect -w "$WS" --server "$URL" --realms mig -y >/dev/null

echo "== Upgrade the database to Keycloak $TO"
start_keycloak "$TO"

echo "== kaji migrate"
"$KAJI" migrate -w "$WS" --server "$URL" --realms mig --dry-run
if "$KAJI" migrate -w "$WS" --server "$URL" --realms mig --dry-run 2>&1 | grep -q "Dry run: 0 file"; then
  echo "(no migration rule applies between $FROM and $TO)"
elif "$KAJI" plan -w "$WS" --server "$URL" --realms mig >/dev/null 2>&1; then
  echo "kaji plan accepted a workspace that needs migrating" >&2
  exit 1
fi
"$KAJI" migrate -w "$WS" --server "$URL" --realms mig -y

echo "== kaji drift (must report no change)"
"$KAJI" drift -w "$WS" --server "$URL" --realms mig
echo "OK: a workspace exported from Keycloak $FROM and migrated to $TO matches the upgraded server"

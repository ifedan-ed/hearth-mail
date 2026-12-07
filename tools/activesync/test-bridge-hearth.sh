#!/bin/bash
# tools/activesync/test-bridge-hearth.sh - the ActiveSync replays with the
# DAV bridge on, against a throwaway Hearth
# (tests/resources/activesync/hearth.txt, run by the tests crate's
# activesync suite), set up as docs/integration.md has the two together:
# on one private Docker network, the bridge at
# http://hearth:8080/remote.php/dav with the phones' own passwords.
#
# What it does:
#   1. builds Hearth's server from the checkout HEARTH_SRC names (Go only:
#      the web app is not built, the server gets a stand-in page, as
#      Hearth's own API tests do) in the Go image, into a Docker volume;
#   2. starts PostgreSQL, Valkey and that Hearth in a Docker network of
#      their own, with generated passwords and memory caps, and Hearth set
#      up as a deployment beside Hearth Mail is: the channel to Hearth Mail
#      on (INTERNAL_LISTEN on Hearth's own address on that network,
#      MAIL_SERVICE_KEY_FILE), without which Hearth makes no Mail app
#      passwords;
#   3. makes the suite's people there (ann and bob, with the addresses
#      ann@example.com and bob@example.com), each with that address as
#      their native Hearth Mail mailbox (the row `hearth mail native set`
#      and provisioning leave; the mail server they would sign in to is
#      the suite's own, which starts only in step 4) and an app password
#      of the Mail scope (tools/activesync/hearth-people.py);
#   4. builds the tests crate with ci/cargo.sh and runs the suite's binary
#      in the toolchain image on that network, the mail accounts' passwords
#      being Hearth's app passwords (HEARTH_MAIL_DAV_AUTH=passthrough,
#      HEARTH_MAIL_DAV_SCHEDULING=server, HEARTH_MAIL_DAV_MISSING_FOLDERS=leave,
#      HEARTH_MAIL_DAV_PRIVATE_NETWORK=true);
#   5. removes the containers, network, volumes and temporary files,
#      whatever happened (a trap), and never touches images.
#
# Never pointed at a real Hearth.
#
# Settings:
#   HEARTH_SRC   a Hearth checkout to build (required; read only)
#   STORE        the mail server's store for the run: RocksDb or PostgreSql
#                (required; with PostgreSql a throwaway one is started)
#   ACTIVESYNC_SPEED=<events>,<contacts>   also fill bob's account and time
#                a device's first sync (tests/src/activesync/speed.rs)
#   NO_LOADWAIT=1   run without /usr/local/bin/loadwait, as ci/cargo.sh
#
# Example:
#   HEARTH_SRC=/path/to/hearth STORE=PostgreSql tools/activesync/test-bridge-hearth.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
: "${HEARTH_SRC:?a Hearth checkout to build}"
: "${STORE:?the store of the mail server for the run, RocksDb or PostgreSql}"
case "$STORE" in RocksDb | PostgreSql) ;; *)
  echo "STORE is $STORE; it takes RocksDb or PostgreSql" >&2
  exit 2
  ;;
esac
[ -f "$HEARTH_SRC/cmd/hearth/main.go" ] || {
  echo "HEARTH_SRC ($HEARTH_SRC) is not a Hearth checkout" >&2
  exit 2
}
hearth_src="$(cd "$HEARTH_SRC" && pwd)"
# The Go toolchain Hearth's go.mod asks for.
go_version="$(sed -n 's/^toolchain go//p' "$hearth_src/go.mod")"
[ -n "$go_version" ] || go_version="$(sed -n 's/^go //p' "$hearth_src/go.mod")"
go_image="${HEARTH_GO_IMAGE:-golang:$go_version-trixie}"
builder="${HM_IMAGE:-hearth-mail-builder:3}"
target="${HM_TARGET:-hearth-mail-target}"
name="hm-bridge-hearth-$$"
network="$name"
tmp="$(mktemp -d)"

# Heavy steps wait for room on a shared server; a machine that is the
# limit itself (CI, a test machine) runs them at once.
waiting() {
  if [ "${NO_LOADWAIT:-}" = 1 ]; then "$@"; else /usr/local/bin/loadwait "$@"; fi
}

cleanup() {
  for container in run hearth build setup pg kv mailpg; do
    docker rm -f "$name-$container" >/dev/null 2>&1 || true
  done
  docker network rm "$network" >/dev/null 2>&1 || true
  # The Go caches stay between runs unless asked otherwise: a second run
  # then builds Hearth in seconds. HEARTH_KEEP_CACHE=0 removes them.
  docker volume rm "$name-bin" "$name-data" >/dev/null 2>&1 || true
  if [ "${HEARTH_KEEP_CACHE:-1}" = 0 ]; then
    docker volume rm hm-bridge-hearth-gocache >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

for image in "$go_image" postgres:18.6-alpine valkey/valkey:9.1.2-alpine; do
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null
done

random() { head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9'; }
umask 077
db_password="$(random)"

# A subnet of its own, so Hearth can have a fixed address on it: its
# channel listens on a named address only (INTERNAL_LISTEN), never all
# interfaces. A /24 in 10.213.0.0/16 not taken by another network.
for _ in $(seq 1 20); do
  subnet="10.213.$((RANDOM % 250 + 1)).0/24"
  docker network create --subnet "$subnet" "$network" >/dev/null 2>&1 && break
  subnet=""
done
[ -n "$subnet" ] || {
  echo "no free subnet in 10.213.0.0/16 for the network $network" >&2
  exit 1
}
hearth_ip="${subnet%.0/24}.10"
docker volume create "$name-bin" >/dev/null
docker volume create "$name-data" >/dev/null
docker volume create hm-bridge-hearth-gocache >/dev/null

echo "Building Hearth from $hearth_src with $go_image"
waiting docker run --rm --name "$name-build" \
  --memory "${HM_MEM:-16g}" --cpus "${HM_CPUS:-8}" \
  -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOFLAGS=-buildvcs=false \
  -v hm-bridge-hearth-gocache:/cache -v "$name-bin:/out" -v "$hearth_src:/src:ro" -w /src \
  "$go_image" sh -c 'go build -o /out/hearth ./cmd/hearth && CGO_ENABLED=0 go build -o /out/hearth-jail ./cmd/hearth-jail'

echo "Starting PostgreSQL, Valkey and Hearth on the network $network"
# Hearth's PostgreSQL as its tests run it (its own settings file).
docker run -d --name "$name-pg" --network "$network" --network-alias postgres \
  --memory 1g -e POSTGRES_PASSWORD="$db_password" -e POSTGRES_DB=hearth \
  --tmpfs /var/lib/postgresql --shm-size 256m \
  -v "$hearth_src/deploy/postgres/postgresql.conf:/etc/postgresql/postgresql.conf:ro" \
  postgres:18.6-alpine postgres -c config_file=/etc/postgresql/postgresql.conf \
  -c shared_buffers=128MB -c max_connections=200 >/dev/null
docker run -d --name "$name-kv" --network "$network" --network-alias valkey \
  --memory 512m valkey/valkey:9.1.2-alpine >/dev/null
until docker exec "$name-pg" pg_isready -U postgres -d hearth >/dev/null 2>&1; do sleep 0.5; done
until docker exec "$name-kv" valkey-cli ping 2>/dev/null | grep -q PONG; do sleep 0.3; done

# Hearth's settings: the least a server needs and the web app's stand-in
# page (WEB_DIR). Its public address must be https or localhost; nothing
# here uses it but the setup's sign-in (as Origin). The bridge reaches
# Hearth by its name on the network, as a deployment's does.
cat >"$tmp/hearth.env" <<ENV
DATABASE_URL=postgres://postgres:$db_password@postgres:5432/hearth?sslmode=disable
VALKEY_URL=redis://valkey:6379/0
PUBLIC_URL=http://localhost:8080
LISTEN=0.0.0.0:8080
MASTER_KEY_FILE=/data/master.key
STORAGE=local
STORAGE_DIR=/data/files
SYNC_LINEAGE_DIR=/data/lineage
WEB_DIR=/data/web
LOG_LEVEL=warn
SIGNIN_FAILURES_PER_IP=10000
INTERNAL_LISTEN=$hearth_ip:8081
MAIL_SERVICE_KEY_FILE=/data/mail-service.key
ENV
hearth() {
  docker run --rm -i --name "$name-setup" --network "$network" --env-file "$tmp/hearth.env" \
    -v "$name-bin:/app:ro" -v "$name-data:/data" "$go_image" "$@"
}
hearth sh -c 'mkdir -p /data/web /data/files /data/lineage \
  && head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n" > /data/master.key \
  && head -c 32 /dev/urandom | od -An -tx1 | tr -d " \n" > /data/mail-service.key'
# The stand-in page has the three markers the server looks for.
printf '%s' '<html data-theme="system"><head><link rel="icon" href="/favicon.svg" type="image/svg+xml" /><!--hearth:boot--></head><body></body></html>' |
  hearth sh -c 'cat > /data/web/index.html'
hearth /app/hearth migrate >/dev/null
: >"$tmp/people"
for person in "ann:Ann Archer" "bob:Bob Baker"; do
  user="${person%%:*}"
  password="$(random)"
  echo "$user $password" >>"$tmp/people"
  printf '%s\n' "$password" | hearth /app/hearth user create \
    --username "$user" --email "$user@example.com" --display-name "${person#*:}" >/dev/null
  # Their native Hearth Mail mailbox: the row `hearth mail native set` and
  # provisioning leave (Hearth's own tests make it so too). That command
  # signs in to the mailbox first, and this replay's mail server starts
  # only later, inside the suite's binary.
  docker exec -i "$name-pg" psql -q -v ON_ERROR_STOP=1 -U postgres -d hearth >/dev/null <<SQL
INSERT INTO mail_accounts (user_id, kind, auth, server, username, secret, native)
SELECT id, 'jmap', 'password', 'https://mail.example.com', '$user@example.com', '\x00', true
FROM users WHERE username = '$user';
SQL
done
docker run -d --name "$name-hearth" --network "$network" --network-alias hearth --ip "$hearth_ip" \
  --memory 2g --cpus 4 -p 127.0.0.1::8080 --env-file "$tmp/hearth.env" \
  -v "$name-bin:/app:ro" -v "$name-data:/data" "$go_image" /app/hearth serve >/dev/null
port="$(docker port "$name-hearth" 8080/tcp | head -n1 | sed 's/.*://')"
for _ in $(seq 1 120); do
  curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && break
  if ! docker ps -q --filter "name=^$name-hearth$" | grep -q .; then
    docker logs --tail 50 "$name-hearth" >&2
    echo "Hearth stopped while starting" >&2
    exit 1
  fi
  sleep 1
done
curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null || {
  docker logs --tail 50 "$name-hearth" >&2
  echo "Hearth did not start" >&2
  exit 1
}
echo "Hearth on http://127.0.0.1:$port (http://hearth:8080 on its network)"

python3 -I "$root/tools/activesync/hearth-people.py" \
  "http://127.0.0.1:$port" http://localhost:8080 "$tmp/people" "$tmp/secrets.env"

cat >"$tmp/test.env" "$tmp/secrets.env" - <<ENV
HEARTH_MAIL_DAV_URL=http://hearth:8080/remote.php/dav
HEARTH_MAIL_DAV_AUTH=passthrough
HEARTH_MAIL_DAV_SCHEDULING=server
HEARTH_MAIL_DAV_MISSING_FOLDERS=leave
HEARTH_MAIL_DAV_PRIVATE_NETWORK=true
ACTIVESYNC_CLOUD=hearth
STORE=$STORE
RUST_MIN_STACK=8388608
ENV
[ -z "${ACTIVESYNC_SPEED:-}" ] || echo "ACTIVESYNC_SPEED=$ACTIVESYNC_SPEED" >>"$tmp/test.env"

# The mail server's own PostgreSQL, when that is its store: in memory, as
# ci/cargo.sh starts it for the suites.
if [ "$STORE" = PostgreSql ]; then
  docker run -d --name "$name-mailpg" --network "$network" --network-alias mailpg \
    --shm-size 2g -e POSTGRES_USER=stalwart -e POSTGRES_PASSWORD=stalwart -e POSTGRES_DB=stalwart \
    -e PGDATA=/dev/shm/pgdata docker.io/library/postgres:16-alpine >/dev/null
  until docker exec "$name-mailpg" pg_isready -q -h 127.0.0.1 -U stalwart -d stalwart; do sleep 1; done
  echo "TEST_POSTGRES_HOST=mailpg" >>"$tmp/test.env"
fi

# Build the suite and find its binary (a path inside the target volume).
STORE="$STORE" "$root/ci/cargo.sh" test -p tests --no-run --message-format=json \
  >"$tmp/build.json"
binary="$(python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    if not line.startswith("{"):
        continue
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and message.get("executable") \
            and message["target"]["name"] == "tests":
        print(message["executable"])
' "$tmp/build.json" | tail -n1)"
[ -n "$binary" ] || {
  echo "could not find the test binary" >&2
  exit 1
}

echo "Running $binary"
status=0
waiting docker run --rm --init --name "$name-run" \
  --network "$network" \
  --memory 4g --cpus 4 \
  --env-file "$tmp/test.env" \
  -v "$target:/target" -v "$root:/src" -w /src/tests \
  "$builder" "$binary" activesync::activesync_tests --nocapture --test-threads=1 || status=$?
if [ "$status" != 0 ]; then
  echo "---- Hearth's log (last lines)" >&2
  docker logs --tail 60 "$name-hearth" >&2 || true
fi
exit "$status"

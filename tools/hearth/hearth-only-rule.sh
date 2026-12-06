#!/bin/bash
# tools/hearth/hearth-only-rule.sh IMAGE - the start-up rule for domains
# switched to Hearth checking (hearthAuthOnly), shown on a release image
# (README, "Hearth App Passwords Only"; crates/common/src/hearth/mod.rs,
# check_hearth_only_domains; docs/decisions.md, 2026-12-05).
#
# Two fresh RocksDB stores, each seeded (`--seed`) with a console tracer (a
# store without one logs nothing). ActiveSync is off in every start: the
# store rule refuses RocksDB with it on, which is not what is shown here.
#   A. A standalone server: no channel to Hearth, no DAV bridge, no
#      switched domain. It must start. (A version that wanted the bridge
#      unconditionally would refuse here.)
#   B. A store seeded with a domain that has hearthAuthOnly on (the seed
#      runs with the channel and the bridge set, as the switch needs):
#      1. started with the channel but without the bridge, the server must
#         refuse and name HEARTH_MAIL_DAV_URL;
#      2. started with both, it must start.
# "Started" is the store warning the server logs after its start-up rules,
# with the container still running a few seconds later.
# Prints PASS/FAIL lines; exit 0 only when all are as expected. The
# container (hmonly-<pid>, so two runs on one machine never meet) and the
# folders are removed at the end.
set -uo pipefail
image="${1:?image}"
name="hmonly-$$"
dir="$(mktemp -d)"
debian='debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2'
status=0
cleanup() {
  docker rm -f "$name" > /dev/null 2>&1 || true
  # The server writes its stores as its own user
  docker run --rm -v "$dir:/d" "$debian" sh -c 'rm -rf /d/*' || true
  rmdir "$dir" 2> /dev/null || true
}
trap cleanup EXIT
check() { # NAME CONDITION-RESULT
  if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; status=1; fi
}

# The channel's shared key, made now: no key-shaped text in the repository
mkdir -p "$dir/secrets"
tr -dc 'a-z0-9' < /dev/urandom | head -c 40 > "$dir/secrets/hearth-key"
chmod 755 "$dir/secrets"
chmod 644 "$dir/secrets/hearth-key"
channel=(-e HEARTH_MAIL_HEARTH_URL=http://hearth:8081 -e HEARTH_MAIL_HEARTH_KEY_FILE=/run/secrets/hearth-key
  -v "$dir/secrets:/run/secrets:ro")
# The five settings a deployment beside Hearth gives the bridge
bridge=(-e HEARTH_MAIL_DAV_URL=http://hearth:8080/remote.php/dav -e HEARTH_MAIL_DAV_AUTH=passthrough
  -e HEARTH_MAIL_DAV_SCHEDULING=server -e HEARTH_MAIL_DAV_MISSING_FOLDERS=leave
  -e HEARTH_MAIL_DAV_PRIVATE_NETWORK=true)

store() { # NAME SEED-CALLS: a fresh store folder seeded with the calls
  mkdir -p "$dir/$1/etc" "$dir/$1/data"
  chmod 777 "$dir/$1" "$dir/$1/etc" "$dir/$1/data"
  echo '{"@type":"RocksDb","path":"/var/lib/hearth-mail/"}' > "$dir/$1/etc/config.json"
  cat > "$dir/$1/etc/seed.json" << JSON
{"using": ["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap:registry"],
 "methodCalls": [["x:Tracer/set", {"create": {"t": {"@type": "Stdout", "level": "info", "ansi": false}}}, "0"]$2]}
JSON
  chmod 644 "$dir/$1/etc/config.json" "$dir/$1/etc/seed.json"
}
mounts() { # NAME
  echo "-v $dir/$1/etc:/etc/hearth-mail -v $dir/$1/data:/var/lib/hearth-mail"
}
seed() { # NAME [docker args]
  local store="$1"
  shift
  # shellcheck disable=SC2046
  timeout 120 docker run --rm --name "$name" -e HEARTH_MAIL_ACTIVESYNC=off "$@" $(mounts "$store") \
    "$image" --config /etc/hearth-mail/config.json --seed /etc/hearth-mail/seed.json 2>&1
}
starts() { # NAME [docker args]: 0 when the server gets past its start
  local store="$1"
  shift
  # shellcheck disable=SC2046
  docker run -d --name "$name" -e HEARTH_MAIL_ACTIVESYNC=off "$@" $(mounts "$store") "$image" > /dev/null
  local started=1
  for _ in $(seq 1 45); do
    if docker logs "$name" 2>&1 | grep -q 'The data store is RocksDB, which is not supported'; then
      started=0
      break
    fi
    [ "$(docker inspect -f '{{.State.Running}}' "$name" 2> /dev/null)" = true ] || break
    sleep 1
  done
  sleep 3
  [ "$(docker inspect -f '{{.State.Running}}' "$name" 2> /dev/null)" = true ] || started=1
  # Without the start, the server's last lines say why
  [ $started = 0 ] || docker logs "$name" 2>&1 | tail -5
  docker rm -f "$name" > /dev/null
  return $started
}

# A. Standalone
store standalone ''
out="$(seed standalone)"
rc=$?
echo "$out" | tail -2
check "A: the standalone store is seeded (exit $rc)" $rc
starts standalone
check "A: a standalone server (no channel, no bridge, no switched domain) starts" $?

# B. A switched domain
store switched ', ["x:Domain/set", {"create": {"d": {"name": "only.example.org", "hearthAuthOnly": true}}}, "1"]'
out="$(seed switched "${channel[@]}" "${bridge[@]}")"
rc=$?
echo "$out" | tail -2
[ $rc = 0 ] && echo "$out" | grep -q 'objects created or updated'
check "B: the store is seeded with a hearthAuthOnly domain (exit $rc)" $?

# shellcheck disable=SC2046
out="$(timeout 90 docker run --rm --name "$name" -e HEARTH_MAIL_ACTIVESYNC=off "${channel[@]}" \
  $(mounts switched) "$image" 2>&1)"
rc=$?
echo "$out" | tail -2
[ $rc -ne 0 ] && [ $rc -ne 124 ] && echo "$out" | grep -q 'hearthAuthOnly is on for only.example.org' &&
  echo "$out" | grep -q 'HEARTH_MAIL_DAV_URL'
check "B1: the channel without the bridge is refused, naming HEARTH_MAIL_DAV_URL (exit $rc)" $?

starts switched "${channel[@]}" "${bridge[@]}"
check "B2: with the channel and the bridge it starts" $?

echo "=== hearthAuthOnly start rule: $([ $status = 0 ] && echo PASS || echo FAIL)"
exit $status

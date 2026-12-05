#!/bin/bash
# tools/hearth/store-rule.sh IMAGE - the start-up store rule, shown on a
# release image (README, "Stores"; crates/common/src/manager/store_support.rs).
#
# Three starts on a fresh RocksDB store, each a throwaway container with no
# published ports:
#   1. ActiveSync on (the default): the server must refuse and exit.
#   2. INBUXA_ACTIVESYNC=off: it must start and name the store in a warning.
#   3. INBUXA_ACTIVESYNC=maybe: it must refuse the value and exit.
# Prints PASS/FAIL lines; exit 0 only when all three are as expected. The
# container (hmrule-server) and the folder are removed at the end.
set -uo pipefail
image="${1:?image}"
name=hmrule-server
dir="$(mktemp -d)"
debian='debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2'
status=0
cleanup() {
  docker rm -f "$name" > /dev/null 2>&1 || true
  # The server writes its store as its own user
  docker run --rm -v "$dir:/d" "$debian" sh -c 'rm -rf /d/*' || true
  rmdir "$dir" 2> /dev/null || true
}
trap cleanup EXIT
mkdir -p "$dir/etc" "$dir/data"
chmod 777 "$dir" "$dir/etc" "$dir/data"
echo '{"@type":"RocksDb","path":"/var/lib/inbuxa/"}' > "$dir/etc/config.json"
chmod 644 "$dir/etc/config.json"
mounts=(-v "$dir/etc:/etc/inbuxa" -v "$dir/data:/var/lib/inbuxa")
check() { # NAME CONDITION-RESULT
  if [ "$2" = 0 ]; then echo "PASS $1"; else echo "FAIL $1"; status=1; fi
}

# 1. Refused
out="$(timeout 90 docker run --rm --name "$name" "${mounts[@]}" "$image" 2>&1)"
rc=$?
echo "$out" | tail -3
[ $rc -ne 0 ] && [ $rc -ne 124 ] && echo "$out" | grep -q 'The search store is RocksDB, and ActiveSync is on'
check "RocksDB with ActiveSync on is refused (exit $rc)" $?

# 2. Starts with a warning
docker run -d --name "$name" -e INBUXA_ACTIVESYNC=off "${mounts[@]}" "$image" > /dev/null
warned=1
for _ in $(seq 1 45); do
  if docker logs "$name" 2>&1 | grep -q 'The data store is RocksDB, which is not tested by this build'; then
    warned=0
    break
  fi
  sleep 1
done
docker logs "$name" 2>&1 | grep 'not tested by this build' | tail -2
check "with INBUXA_ACTIVESYNC=off the store is named in a warning" $warned
[ "$(docker inspect -f '{{.State.Running}}' "$name" 2> /dev/null)" = true ]
check "and the server is running" $?
docker rm -f "$name" > /dev/null

# 3. A wrong value
out="$(timeout 90 docker run --rm --name "$name" -e INBUXA_ACTIVESYNC=maybe "${mounts[@]}" "$image" 2>&1)"
rc=$?
echo "$out" | tail -2
[ $rc -ne 0 ] && [ $rc -ne 124 ] && echo "$out" | grep -q 'INBUXA_ACTIVESYNC is "maybe"; it takes on or off'
check "INBUXA_ACTIVESYNC=maybe is refused (exit $rc)" $?

echo "=== store rule: $([ $status = 0 ] && echo PASS || echo FAIL)"
exit $status

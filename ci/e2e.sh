#!/bin/bash
# ci/e2e.sh IMAGE [SECTION...] - the end-to-end run against a built image,
# on a machine where the caller is not root.
#
# tools/hearth/e2e/all.sh (the test bed up, smoke.py, e2e.py, the ActiveSync
# replays, load.py, the bed down) expects to be root: it hands the server's
# folders to the server's user and reads them back, and e2e.py and load.py
# need Python packages the machine may not have. So the whole run is
# started in one small driver container, as root, on the host's network,
# with the host's Docker socket. The checkout and the proof folder are
# mounted at the paths they have on the host, because the bed's own
# `docker run -v` lines name host paths.
#
# With SECTION names (e2e.py's: outbound, inbound, contacts, ...) only
# smoke.py and those sections run.
#
# The bed's containers and ports have fixed names (hmproof-*), so one bed
# per machine: this stops (exit 4) when one is already up. The proof
# folder is HM_PROOF_DIR, by default .proof in the checkout; it is emptied
# at the end. The image is left alone.
#
# Examples:
#   ci/build-image.sh && ci/e2e.sh hearth-mail:$(git rev-parse --short=12 HEAD)
#   ci/e2e.sh hearth-mail:0123456789ab inbound contacts
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
image="${1:?usage: ci/e2e.sh IMAGE [SECTION...]}"; shift
dir="${HM_PROOF_DIR:-$root/.proof}"
driver=hearth-mail-e2e-driver:1

docker image inspect "$image" >/dev/null 2>&1 || { echo "ci/e2e.sh: no image $image here (ci/build-image.sh builds it)" >&2; exit 2; }
if docker ps -a --format '{{.Names}}' | grep -q '^hmproof-'; then
  echo "ci/e2e.sh: a test bed is already up on this machine (hmproof-*); not started" >&2
  exit 4
fi
docker image inspect "$driver" >/dev/null 2>&1 || docker build -q -t "$driver" - >/dev/null <<'DOCKERFILE' || exit 1
FROM docker:27-cli AS cli
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir dkimpy pynacl dnspython websockets
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
DOCKERFILE

mkdir -p "$dir"
# The bed stays up when the driver ends (HM_E2E_KEEP=1, and no `run.sh
# down` after the sections): this script reads the server's log from it and
# then removes it, below.
if [ $# -eq 0 ]; then
  inner='tools/hearth/e2e/all.sh "$IMAGE"'
else
  inner='tools/hearth/e2e/run.sh up "$IMAGE" || exit 1
status=0
python3 -u tools/hearth/smoke.py || status=1
python3 -u tools/hearth/e2e/e2e.py "$@" || status=1
exit $status'
fi
docker run --rm --init --name "hearth-mail-e2e-$$" --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$root:$root:ro" -v "$dir:$dir" -w "$root" \
  -e IMAGE="$image" -e HM_PROOF_DIR="$dir" -e PYTHON=python3 -e PYTHONDONTWRITEBYTECODE=1 -e HM_E2E_KEEP=1 \
  ${HM_E2E_SERVER_ARGS:+-e HM_E2E_SERVER_ARGS="$HM_E2E_SERVER_ARGS"} \
  "$driver" bash -c "$inner" e2e "$@"
status=$?

# A failed run shows the server's own account of it before the bed goes:
# its warnings, errors and bans (refusals, failed lookups), the last 150
if [ "$status" != 0 ] && docker inspect hmproof-server >/dev/null 2>&1; then
  echo "=== server log (warnings, errors and bans, last 150)"
  docker logs hmproof-server 2>&1 | grep -iE 'ban|block|warn|error' | tail -n 150
fi

# Whatever a stopped run left: the bed by its exact names, and what is in
# the proof folder, whose files belong to root and to the server's user.
# The folder itself stays: a runner may give it as a mount point of its
# own (mailrun's job folder), which cannot be removed from inside.
docker rm -f hmproof-admin hmproof-server hmproof-pg hmproof-dns hmproof-sink hmproof-hearth >/dev/null 2>&1
docker network rm hmproof >/dev/null 2>&1
docker run --rm -v "$dir:/proof" "$driver" find /proof -mindepth 1 -delete
echo "ci/e2e.sh: $image: $([ $status = 0 ] && echo PASS || echo FAIL)"
exit $status

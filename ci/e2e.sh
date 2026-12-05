#!/bin/bash
# ci/e2e.sh [all|rule] - build the release image from this checkout and
# prove it from the outside, as one of the ci scripts a test machine's
# runner can start.
#
#   ci/e2e.sh          the whole end-to-end bed (tools/hearth/e2e/all.sh)
#   ci/e2e.sh rule     only the start-up store rule on the image
#                      (tools/hearth/store-rule.sh, where the checkout has it)
#
# What it adds to those scripts:
# - the image: ci/build-image.sh (HM_REVISION names the commit where the
#   checkout is a copy without .git), removed again at the end unless
#   HM_E2E_KEEP_IMAGE=1;
# - the Python packages e2e.py and load.py need (dkimpy, pynacl, dnspython,
#   websockets): installed into the bed's folder with pip in a Python
#   container of the machine's own Python version, so the machine needs no
#   venv or pip of its own;
# - the bed's folder: HM_PROOF_DIR, by default .proof in the checkout,
#   removed at the end (some of its files are written by containers as
#   root, so a container removes them).
#
# The bed has fixed container names (hmproof-*): one run at a time on a
# machine. This script refuses to start while a bed is up and never
# removes one it did not start.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
mode="${1:-all}"
case "$mode" in all | rule) ;; *) echo "usage: $0 [all|rule]" >&2; exit 2 ;; esac
if docker ps -a --format '{{.Names}}' | grep -q '^hmproof'; then
  echo "e2e: a test bed is already up (hmproof-*), not this run's to remove" >&2
  exit 4
fi
rev="${HM_REVISION:-$(git rev-parse HEAD)}" || exit 2
image="hearth-mail:${rev:0:12}"
export HM_REVISION="$rev"
export HM_PROOF_DIR="${HM_PROOF_DIR:-$root/.proof}"
debian='debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2'

ci/build-image.sh "$image" 2>&1 | tail -4
docker image inspect "$image" > /dev/null || { echo "e2e: no image $image" >&2; exit 1; }

cleanup() {
  mkdir -p "$HM_PROOF_DIR"
  docker run --rm -v "$HM_PROOF_DIR:/p" "$debian" sh -c 'rm -rf /p/* /p/.[!.]*' || true
  rmdir "$HM_PROOF_DIR" 2> /dev/null || true
  [ "${HM_E2E_KEEP_IMAGE:-}" = 1 ] || docker image rm "$image" > /dev/null || true
}
trap cleanup EXIT

if [ "$mode" = rule ]; then
  [ -x tools/hearth/store-rule.sh ] || { echo "e2e: this checkout has no tools/hearth/store-rule.sh" >&2; exit 2; }
  tools/hearth/store-rule.sh "$image"
  exit $?
fi

# The packages, for the machine's own python3 (compiled parts are built
# for one Python version)
mkdir -p "$HM_PROOF_DIR/py"
pyver="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')" || exit 5
docker run --rm -v "$HM_PROOF_DIR/py:/py" "python:$pyver-slim" \
  pip -q install --no-cache-dir --root-user-action=ignore --target /py \
  dkimpy pynacl dnspython websockets || exit 5
cat > "$HM_PROOF_DIR/python" << PY
#!/bin/sh
PYTHONPATH="$HM_PROOF_DIR/py" exec python3 "\$@"
PY
chmod +x "$HM_PROOF_DIR/python"
"$HM_PROOF_DIR/python" -c 'import dkim, nacl, dns, websockets' || exit 5

PYTHON="$HM_PROOF_DIR/python" tools/hearth/e2e/all.sh "$image"
rc=$?
if docker ps -a --format '{{.Names}}' | grep '^hmproof'; then
  echo "e2e: bed containers left, removing them" >&2
  tools/hearth/e2e/run.sh down || true
fi
echo "e2e: image $image, exit $rc"
exit $rc

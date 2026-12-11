#!/bin/bash
# ci/bridge-test.sh hearth [ARGS...] - the ActiveSync suite with the DAV
# bridge on, against a throwaway Hearth, as one of the ci scripts a test
# machine's runner can start.
#
#   HEARTH_SRC=<a Hearth checkout> STORE=PostgreSql ci/bridge-test.sh hearth
#
# It only starts the script: tools/activesync/test-bridge-hearth.sh says
# what it needs and does, and takes the settings and arguments given here
# unchanged. HEARTH_SRC may be relative to the checkout (a copy of
# Hearth's source placed inside it travels to the machine with it).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [ "${1:-}" != hearth ]; then
  echo "usage: $0 hearth [ARGS...]" >&2
  exit 2
fi
shift
exec tools/activesync/test-bridge-hearth.sh "$@"

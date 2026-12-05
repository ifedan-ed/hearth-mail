#!/bin/bash
# ci/bridge-test.sh hearth|nextcloud [ARGS...] - the ActiveSync suite with
# the DAV bridge on, against a throwaway cloud, as one of the ci scripts a
# test machine's runner can start.
#
#   HEARTH_SRC=<a Hearth checkout> STORE=PostgreSql ci/bridge-test.sh hearth
#   ci/bridge-test.sh nextcloud server
#
# It only chooses the script: tools/activesync/test-bridge-hearth.sh and
# test-bridge-nextcloud.sh say what they need and do, and take the
# settings and arguments given here unchanged. HEARTH_SRC may be relative
# to the checkout (a copy of Hearth's source placed inside it travels to
# the machine with it).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
case "${1:-}" in
  hearth | nextcloud) ;;
  *)
    echo "usage: $0 hearth|nextcloud [ARGS...]" >&2
    exit 2
    ;;
esac
cloud="$1"
shift
exec "tools/activesync/test-bridge-$cloud.sh" "$@"

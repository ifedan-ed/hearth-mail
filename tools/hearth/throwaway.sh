#!/bin/bash
# tools/hearth/throwaway.sh up IMAGE | down
#
# A throwaway Hearth Mail instance for proving an image, never the live
# server: its own Docker network, a fresh Postgres (the live server's
# postgres:16-alpine digest), a stand-in for Hearth's internal listener
# (tools/hearth/e2e/hearth.py) and the server with the channel to it, on
# 127.0.0.1 ports only. Every mailbox signs in through Hearth, so the
# stand-in answers the sign-ins: the passwords it accepts are in
# $HM_PROOF_DIR/hearth/state.json, which smoke.py and e2e.py write. State
# lives in $HM_PROOF_DIR (default /srv/hearth-mail-proof)
# and goes with `down`.
#
# `up` starts the server in bootstrap mode with a recovery administrator,
# then tools/hearth/smoke.py does the setup (bootstrap, domains, users) and
# the checks. Ports (127.0.0.1): SMTP 22525, submissions 22465, submission
# 22587, IMAP 22143, IMAPS 22993, POP3S 22995, ManageSieve 24190, HTTP
# 28080, HTTPS 28443.
#
# For the end-to-end run (tools/hearth/e2e/run.sh): HM_PROOF_SUBNET makes
# the network with a fixed subnet, HM_PROOF_SERVER_ARGS adds docker run
# arguments to the server (its address, its DNS resolver, more settings),
# HM_PROOF_HEARTH_ARGS to the stand-in (its address) and
# HM_PROOF_HEARTH_URL is where the server reaches it (default by name).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
dir="${HM_PROOF_DIR:-/srv/hearth-mail-proof}"
net=hmproof
python_image='python:3.13-slim'
hearth_url="${HM_PROOF_HEARTH_URL:-http://hmproof-hearth:8081}"
pg_image='postgres:16-alpine@sha256:0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab'

case "${1:-}" in
up)
  image="${2:?image}"
  mkdir -p "$dir/etc" "$dir/data" "$dir/pg"
  chmod 700 "$dir"
  # Throwaway secrets, made here and kept only in the proof directory.
  [ -s "$dir/pg-password" ] || (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$dir/pg-password")
  [ -s "$dir/recovery-admin" ] || (umask 077; printf 'admin:%s' "$(head -c 18 /dev/urandom | base64 | tr -d '/+=')" > "$dir/recovery-admin")
  chown -R 2000:2000 "$dir/etc" "$dir/data" "$dir/recovery-admin"
  # The channel's key, made fresh: one copy for the server (read once as
  # it starts) and one the stand-in checks requests against, which e2e.py
  # changes to see a refused key. World-readable because the server's user
  # (2000) reads its copy; the directory above is ours alone. The
  # stand-in's state starts empty: it accepts no password until the setup
  # names them.
  mkdir -p "$dir/hearth"
  head -c 36 /dev/urandom | base64 | tr -d '/+=\n' > "$dir/hearth-key"
  cp "$dir/hearth-key" "$dir/hearth/key"
  echo '{}' > "$dir/hearth/state.json"
  chmod 644 "$dir/hearth-key" "$dir/hearth/key"
  chmod 666 "$dir/hearth/state.json"
  chmod 777 "$dir/hearth"
  docker network inspect "$net" >/dev/null 2>&1 ||
    docker network create ${HM_PROOF_SUBNET:+--subnet "$HM_PROOF_SUBNET"} "$net" >/dev/null
  docker run -d --name hmproof-hearth --network "$net" --memory 128m ${HM_PROOF_HEARTH_ARGS:-} \
    -v "$here/e2e/hearth.py:/hearth.py:ro" -v "$dir/hearth:/state" \
    "$python_image" python3 -u /hearth.py >/dev/null
  docker run -d --name hmproof-pg --network "$net" --memory 1g \
    -e POSTGRES_DB=hearth_mail -e POSTGRES_USER=hearth_mail -e POSTGRES_PASSWORD_FILE=/run/pg-password \
    -v "$dir/pg-password:/run/pg-password:ro" -v "$dir/pg:/var/lib/postgresql/data" \
    "$pg_image" >/dev/null
  until docker exec hmproof-pg pg_isready -U hearth_mail -d hearth_mail >/dev/null 2>&1; do sleep 1; done
  docker run -d --name hmproof-server --network "$net" --hostname hmproof-server --init \
    --read-only --tmpfs /tmp:size=256m,uid=2000,gid=2000 --cap-drop ALL \
    --security-opt no-new-privileges:true --memory 2g --pids-limit 512 \
    -e HEARTH_MAIL_RECOVERY_ADMIN_FILE=/run/recovery-admin \
    -e HEARTH_MAIL_PUBLIC_URL=http://127.0.0.1:28080 \
    -e HEARTH_MAIL_HEARTH_URL="$hearth_url" -e HEARTH_MAIL_HEARTH_KEY_FILE=/run/hearth-key \
    -v "$dir/hearth-key:/run/hearth-key:ro" \
    -v "$dir/recovery-admin:/run/recovery-admin:ro" \
    -v "$dir/etc:/etc/hearth-mail" -v "$dir/data:/var/lib/hearth-mail" \
    -p 127.0.0.1:22525:25 -p 127.0.0.1:22465:465 -p 127.0.0.1:22587:587 \
    -p 127.0.0.1:22143:143 -p 127.0.0.1:22993:993 -p 127.0.0.1:22995:995 \
    -p 127.0.0.1:24190:4190 -p 127.0.0.1:28080:8080 -p 127.0.0.1:28443:443 \
    ${HM_PROOF_SERVER_ARGS:-} "$image" >/dev/null
  echo "up: $image (state in $dir)"
  ;;
down)
  docker rm -f hmproof-server hmproof-pg hmproof-dns hmproof-sink hmproof-hearth >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  # Its contents, then the folder itself unless it is a mount point (the
  # driver container of ci/e2e.sh mounts it), which stays behind empty
  [ -d "$dir" ] && find "$dir" -mindepth 1 -delete
  mountpoint -q "$dir" 2>/dev/null || rm -rf "$dir"
  echo "down: containers, network and $dir removed"
  ;;
*)
  echo "usage: $0 up IMAGE | down" >&2; exit 2 ;;
esac

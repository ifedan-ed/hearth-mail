#!/bin/bash
# SPDX-FileCopyrightText: 2026 Hearth Mail
# SPDX-License-Identifier: AGPL-3.0-only
#
# backup.sh - save this mail server into a restic repository.
#
# Why a database dump and not `hearth-mail --export`: PostgreSQL holds every
# message, folder, account and setting, and pg_dump reads it as it was at one
# moment while the server goes on working. The export reads one part after the
# other, so what arrives meanwhile can be in one part and missing in another;
# it is sound only while nothing changes.
#
# Two snapshots a run: "database" (the dump) and "settings" (this folder's
# files: .env, the compose files, secrets, etc). Older ones are thinned out.
# The repository and its password are in backup.env, and `restic init` made it
# (README, "Backing up"): this script never makes one, so a repository that
# went missing is an error and not a new, empty start.
# It ends with an error, and leaves no database snapshot, when the dump fails.
set -euo pipefail
cd "$(dirname "$0")"
set -a
. ./backup.env
set +a

# Uncompressed: restic compresses, and finds the parts it already has.
restic backup --host hearth-mail --tag database --stdin-filename hearth_mail.dump \
  --stdin-from-command -- \
  docker compose exec -T postgres pg_dump -U hearth_mail -Fc -Z0 hearth_mail

files=(.env docker-compose.yml backup.sh secrets etc unbound)
[ -e docker-compose.dav.yml ] && files+=(docker-compose.dav.yml)
restic backup --host hearth-mail --tag settings "${files[@]}"

restic forget --host hearth-mail --group-by host,tags --prune \
  --keep-daily "${KEEP_DAILY:-7}" --keep-weekly "${KEEP_WEEKLY:-4}" --keep-monthly "${KEEP_MONTHLY:-12}"

# Reads a part of the repository back each time, so damage is noticed.
restic check --read-data-subset=5%
echo "Hearth Mail saved: $(date -Is)"

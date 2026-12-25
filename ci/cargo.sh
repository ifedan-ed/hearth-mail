#!/bin/bash
# ci/cargo.sh ARGS... - run cargo in the pinned build image (ci/builder.Dockerfile).
#
# Why: a full build of this workspace compiles RocksDB, aws-lc and ~900 crates
# and its release link is a single fat-LTO step, so an uncapped build can take
# most of the machine. This wrapper:
#   - waits for room and runs at low priority through /usr/local/bin/loadwait
#     where the machine has it (skipped when NO_LOADWAIT=1, as in CI where
#     the runner is the limit); anywhere else cargo just runs;
#   - caps the container's memory (HM_MEM, default 16g) and CPUs (HM_CPUS,
#     default 8) and cargo's parallel jobs (HM_JOBS, default 8);
#   - keeps the cargo registry and the target directory in named volumes
#     (hearth-mail-cargo, and hearth-mail-target or HM_TARGET), so repeat builds are incremental
#     and nothing is written into the checkout as root;
#   - turns core dumps off: a crashed test once left a 220 MB core file in
#     the checkout (tests/core.7), which then got committed;
#   - with HM_PG=1, starts a throwaway PostgreSQL 16 for the integration
#     suites (STORE=PostgreSql) and runs cargo in its network namespace, so
#     the suites find it on 127.0.0.1:5432 (TEST_POSTGRES_HOST); its data
#     is in memory and it is removed, by its exact name, when cargo ends.
#     HM_PG_STATS=1 also prints the statements PostgreSQL spent the most
#     time on, with their call counts, before it is removed.
#
# Examples:
#   ci/cargo.sh build -p hearth-mail --locked
#   HM_TARGET=hearth-mail-target-wt ci/cargo.sh check   (a second checkout)
#   ci/cargo.sh test --workspace --exclude tests --locked
#   HM_PG=1 STORE=PostgreSql ci/cargo.sh test -p tests --locked -- --test-threads=1
#   HM_MEM=24g ci/cargo.sh build -p hearth-mail --release --locked
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
image="${HM_IMAGE:-hearth-mail-builder:3}"
docker image inspect "$image" >/dev/null 2>&1 ||
  docker build -q -t "$image" -f "$root/ci/builder.Dockerfile" "$root/ci" >/dev/null

# The suites' PostgreSQL, when asked for. Its data lives in memory (shm):
# nothing to clean but the container, and a suite's many small commits
# don't wait for a disk.
pg=()
if [ "${HM_PG:-}" = 1 ]; then
  pg_name="hearth-mail-pg-$$"
  # HM_PG_STATS=1: PostgreSQL counts every statement (pg_stat_statements),
  # and the 40 it spent the most time on are printed when cargo ends (one
  # line per statement text: each test store is a schema of its own). That
  # is how a query run once per row in a loop shows up: by its call count.
  pg_server=()
  if [ "${HM_PG_STATS:-}" = 1 ]; then
    pg_server=(-c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all)
  fi
  docker run -d --rm --name "$pg_name" --shm-size 2g \
    -e POSTGRES_USER=stalwart -e POSTGRES_PASSWORD=stalwart -e POSTGRES_DB=stalwart \
    -e PGDATA=/dev/shm/pgdata \
    docker.io/library/postgres:16-alpine "${pg_server[@]}" >/dev/null
  pg_end() {
    if [ "${HM_PG_STATS:-}" = 1 ]; then
      echo "ci/cargo.sh: PostgreSQL's statements by total time (ms)"
      docker exec "$pg_name" psql -U stalwart -d stalwart -P pager=off -c "
        SELECT sum(calls) AS calls, round(sum(total_exec_time)) AS total_ms,
               round((sum(total_exec_time) / sum(calls))::numeric, 3) AS mean_ms,
               sum(rows) AS rows,
               left(regexp_replace(query, '\\s+', ' ', 'g'), 160) AS statement
        FROM pg_stat_statements GROUP BY query ORDER BY 2 DESC LIMIT 40" || true
    fi
    # -v: the image declares a data volume, which Docker makes for every
    # container though PGDATA is elsewhere; remove that (empty) anonymous
    # volume with the container, whichever of --rm and this gets there first
    docker rm -f -v "$pg_name" >/dev/null 2>&1
  }
  trap pg_end EXIT
  for _ in $(seq 60); do
    docker exec "$pg_name" pg_isready -q -h 127.0.0.1 -U stalwart -d stalwart && break
    sleep 1
  done
  docker exec "$pg_name" pg_isready -q -h 127.0.0.1 -U stalwart -d stalwart ||
    { echo "ci/cargo.sh: PostgreSQL did not start" >&2; exit 1; }
  if [ "${HM_PG_STATS:-}" = 1 ]; then
    docker exec "$pg_name" psql -U stalwart -d stalwart -qc "CREATE EXTENSION pg_stat_statements"
  fi
  pg=(--network "container:$pg_name" -e TEST_POSTGRES_HOST=127.0.0.1)
fi

run=(docker run --rm --init
  --name "hearth-mail-cargo-$$"
  "${pg[@]}"
  --memory "${HM_MEM:-16g}" --memory-swap "${HM_MEM:-16g}"
  --cpus "${HM_CPUS:-8}"
  --ulimit core=0
  -e CARGO_BUILD_JOBS="${HM_JOBS:-8}"
  -e CARGO_TARGET_DIR=/target
  -e RUST_MIN_STACK=8388608
  -e TMPDIR=/target/tmp
  -v hearth-mail-cargo:/usr/local/cargo/registry
  -v "${HM_TARGET:-hearth-mail-target}:/target"
  -v "$root:/src"
  -w /src)
# Pass the test harness's settings through when they are set.
for v in STORE COORDINATOR LOG SPAM_RULES_URL RUST_LOG RUST_BACKTRACE HEARTH_MAIL_REVISION; do
  [ -n "${!v:-}" ] && run+=(-e "$v=${!v}")
done
run+=("$image" bash -c 'mkdir -p /target/tmp && exec cargo "$@"' cargo "$@")

# Not exec: the EXIT trap above has PostgreSQL to remove.
if [ "${NO_LOADWAIT:-}" = 1 ] || [ ! -x /usr/local/bin/loadwait ]; then
  "${run[@]}"
else
  /usr/local/bin/loadwait "${run[@]}"
fi

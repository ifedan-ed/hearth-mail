# Deliverability digest, quota 452, SQL stores, upload access (branches digest-alarms, quota-452, sql-stores, upload-access)

Checked, 2026-12-04/05.

- digest-alarms: unit and deliverability tests pass on PostgreSQL.
- quota-452: the e2e failure at android.txt:93 was the replay harness,
  not the quota change. replay.py set receivedAt per script, so two
  deliveries fell in the same second. One rising counter for the whole
  run fixes it. The vacation and app-password SMTP failures were the
  same on main.
- sql-stores: the store rule's warning never printed, because a RocksDB
  store from config.json has no tracer; the rule now seeds one.
  PostgreSQL and other SQL stores are supported, and every other backend
  is "not supported". Refusing non-SQL stores outright was weighed and
  not done: the upgrade checks run on RocksDB (docs/decisions.md). In
  CI, the pool_timeout proxy connected to 127.0.0.1, while CI's
  PostgreSQL host is "postgres"; fixed. Final: unit 1165/0, PostgreSQL
  suite 109/0/44, full e2e 97 pass.
- upload-access: upload rights, and push sessions ended when access goes.
  Every new test failed on the old code first; the old code also posted
  group mail over Web Push after the user left the group. Two jobs on one
  target volume share /target/tmp and collide, so runs went one at a
  time. Final: lib tests 1179/0/7, the access suites 6/0 on RocksDB and
  PostgreSQL, clippy at the base's 99 warnings.
- Lesson: one target volume for several branches gave stale builds,
  because rsync keeps mtimes. Each branch now has its own volume.

All merged.

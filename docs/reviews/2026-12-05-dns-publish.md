# DNS publishing faults (branch dns-publish)

Checked, 2026-12-05: how the DNS task stops and retries, and the removal
of records it published.

Found and fixed:
- Fault 1, the stop and retry rules (task_manager/dns/failure.rs). Before,
  a refused or wrong provider token kept a task retrying.
- Fault 2: published records were not remembered, so they could not be
  removed. Domain v5 now holds publishedRecords, and a removal task
  removes them.
- The DKIM task published and removed its keys' records itself (4
  set_rrset calls). They are now listed through dns::note_dns_change.

Proof: 9 of the new tests fail with the old stop and retry rules
(mutation run). The integration suite passes on RocksDB and PostgreSQL.
Merged.

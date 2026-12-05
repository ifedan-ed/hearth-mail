# Hearth channel and auth: end-to-end bed findings (branches hearth-channel, hearth-auth)

Checked, 2026-12-05: the contacts and smoke end-to-end runs, the
PostgreSQL system tests, and the full end-to-end bed on the channel and
auth images.

Found:
- The contacts e2e failure was a bed fault, not a product fault. e2e.py
  put "tag GTUBE" in the Subject, but the GTUBE_TEST rule fires only when
  the Subject is exactly the pattern, so the mail scored as ham. Fixed:
  an exact Subject, and the message is found by its body. Contacts 9/9,
  smoke 49/49.
- "SMTP Connection unexpectedly closed" in the full e2e is the shipped
  throttle of 5 sessions/s per IP. Branch e2e-bed paces the bed.
- The PostgreSQL system_tests failure on main ("Store is not empty") is
  fixed by pg-green.
- lmtp_delivery is flaky on auth in full suites (2/2, 1/3 alone); main
  passed 6/6. It stayed open in docs/progress.md.
- The security review round on auth: mail-only and console scopes,
  HTTP mail routes only, an HMAC cache key with the protocol, 429 memory,
  a semaphore of 64, audit, and the OAuth page/device/bearer rules,
  with tests.

Outcome: channel pushed 803784b0 and merged.

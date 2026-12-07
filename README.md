# Hearth Mail

A mail server. It runs on its own, for any standard mail client, with
nothing else needed; it is also the mail server of
the Hearth suite, and works with Nextcloud or Hearth for contacts,
calendars and files.

Hearth Mail is a fork of [inbuxa](https://git.coffeylabs.org/inbuxa/inbuxa-server)
27.1-rc.39, itself a fork of Stalwart, with calendars, contacts and files
taken out. It is maintained on its own from that point.

## What it does

- JMAP for mail, with push (EventSource, WebSocket, Web Push).
- IMAP4rev2 and IMAP4rev1, POP3.
- SMTP: receiving on port 25, submission on 465 and 587, outbound delivery
  with queues, DANE, MTA-STS and REQUIRETLS.
- DKIM, SPF, DMARC and ARC checks and signing; DMARC and TLS reports, sent
  and received.
- Sieve filters and vacation replies, managed over ManageSieve or JMAP.
- A spam filter with rules, DNS blocklists and a learned model. With
  Hearth, mail from a sender in the recipient's contacts skips the spam
  folder.
- Meeting invitations are tagged with the `$itip` keyword, so any client
  can list them (IMAP `SEARCH KEYWORD $itip`, JMAP `hasKeyword`).
- Its own validating DNS resolver in the Compose and Helm examples, for
  DNSSEC, DANE and DNS blocklists.
- Many users, groups, shared mailboxes, domains and tenants; mailing lists
  and masked addresses.
- Disk quotas for accounts and tenants. Mail from another server for a
  mailbox that is already full is refused with a temporary code
  (`452 4.2.2`), so the sender retries and nothing is lost.
- Sign-in with passwords, app passwords, passkeys, OAuth and OpenID
  Connect providers.
- Undelete for mail and Sieve scripts, legal holds, account locks with
  delegates, mail rules and data loss prevention, an audit log.
- Automatic certificates (ACME) and DNS records for its domains: the
  server publishes a domain's records at its DNS provider and keeps the
  list of what it published (`publishedRecords` of a domain in the
  management API).
  - Removing a domain removes exactly those records from the zone: other
    values at the same names stay, and so does a record someone changed
    since. A provider that cannot be reached does not hold the removal
    up; the clean-up is tried again and reports what it left.
  - Switching a domain back to manual DNS leaves its records in place.
  - Credentials the provider refuses, or a zone it does not have, fail
    the publish at the first answer, with a short reason.
- A management API (JMAP), used by Hearth's Administration and by scripts.

What it does not do: calendars (CalDAV, JMAP Calendars), contacts (CardDAV,
JMAP Contacts) and files (WebDAV, JMAP FileNode). Use Nextcloud or Hearth
for those; docs/integration.md shows how they fit together.

## Mail clients

Any client that speaks IMAP and SMTP works: Thunderbird, Apple Mail,
Outlook, K-9 and the other phone apps. Thunderbird and Outlook find the
settings by themselves from the email address (autoconfig, Autodiscover in
its POX, SOAP and JSON forms, and SRV records). JMAP clients use `https://<host>/.well-known/jmap`.

Exchange ActiveSync (14.1 and 16.1) is served at
`https://<host>/Microsoft-Server-ActiveSync`: iPhone Mail, Outlook for iOS
and Android, and Android's Exchange apps get mail with push, and, through
the cloud, calendars, contacts, tasks and notes, in one account set up
from the address and the password. `https://<host>/setup` gives iPhones
and Macs a profile with the mail account and the cloud's calendars and
contacts. Autodiscover answers in its POX, SOAP and JSON forms, so
Outlook and phones find the server from the address alone.
docs/activesync.md has the details.

Calendars, contacts, tasks and notes are not stored in Hearth Mail: the
DAV bridge reads and writes them in the cloud over CalDAV and CardDAV
(settings below), so the same items show in Hearth or Nextcloud and any
DAV client. Without the bridge, ActiveSync serves mail only.

- With Hearth: the phone's one password (a Hearth app password of the
  Mail scope) opens mail, calendars, contacts and tasks. Hearth syncs no
  notes with phones. Hearth sends meeting invitations and answers, so
  nobody gets two.
- With Nextcloud: the same, with an app password each person links once.

Tested with replayed sessions of iPhone Mail, Outlook mobile and an
Android client, written from Microsoft's protocol documents, and against a
throwaway Hearth and a throwaway Nextcloud 35. Not yet tried with real
devices.

## Limits

No limit that would refuse ordinary use ships: many people behind one
address (an office, a mobile carrier's NAT, Hearth itself) and busy
sending servers are never turned away by a default.

- No inbound throttle: any number of SMTP sessions and messages from one
  address, on port 25 and on submission.
- No per-address limit on HTTP requests without a sign-in, and no ban
  for refused recipients.
- No cap on how many requests or uploads one account has in progress:
  a phone, a mail program, web mail and Hearth share an account. The
  machine is protected server-wide: requests run on one worker thread per
  CPU core and each listener takes 8,192 connections at a time.

Wrong passwords, as Gmail and Hearth handle them:

- An account waits after wrong passwords from addresses it has never
  signed in from: three are free, then 1, 2, 4, 8 ... minutes after each
  further one, at most `HEARTH_MAIL_SIGNIN_MAX_WAIT_MINUTES` (60 by default,
  1 to 1440). The mail program is told to try again later and keeps its
  password. A right password ends the wait.
- An address the account signed in from before (remembered 90 days) is
  never held back by strangers' wrong passwords; it has ten free ones of
  its own. One phone with an old password never shuts out the other
  people behind its address.
- An address is blocked only for spraying: more than 20 different
  accounts with a wrong password from it within an hour block it for an
  hour (`x:Security` `authBanRate` and `authBanPeriod`). Refused tokens
  and passkeys never count: they can't be guessed. An allowed address
  (`x:AllowedIp`, an address or a network such as `172.18.0.0/16`) is
  never blocked; put Hearth's own address there when it signs in for
  many people.
- On a domain that takes Hearth app passwords only (`hearthAuthOnly`)
  nothing is counted here: Hearth's own lockout counts per account, its
  "no" is the protocol's ordinary failure and its wait a "try again
  later". No wrong password there blocks an address.

What else ships, each one a single setting in the admin console:

- A ban after 150 SMTP sessions a day that outlive the session's time
  limit (10 minutes), and after 30 protocol errors a day or one request
  for a known attack path (such as `/wp-admin`).
- Per account: 1,000 HTTP requests a minute, 16 IMAP sessions at a time
  and 2,000 IMAP commands a minute.
- Per account: a daily sending limit of 500 recipients in 24 hours, as
  Gmail sets for its free accounts. Every recipient of every message the
  account submits counts, over SMTP or JMAP, local ones included; a
  message that would cross the limit is refused whole (SMTP `550 5.4.5`,
  JMAP `overQuota`), and a recipient stops counting 24 to 25 hours after
  it was sent. The default is `x:Email` `maxDailyRecipients` (the
  console's Email defaults, Daily Recipients), an account's own is its
  `maxDailyRecipients` quota, each from 1 to 1,000,000. The count is
  kept in the store's counters, so every node of a cluster shares it.
- Per message and session: 100 MB a message, 20 MB an attachment written
  in JMAP, 100 recipients a message, 100 messages per SMTP session, 5
  refused recipients before a session is ended.
- Mailbox and tenant quotas, the outgoing queue's quota (100,000
  messages, 10 GB) and the spam filter.
- 8,192 connections at a time on each listener.

An administrator can add inbound throttles (the console's Inbound Rate
Limits, `x:MtaInboundThrottle`: by address, sender, recipient, domain
and more) and the two per-address limits above (`x:Http`
`rateLimitAnonymous`, `x:Security` `abuseBanRate`). A connection refused by a throttle or by a full listener
gets its protocol's "try again later": SMTP `421`, IMAP `* BYE`, POP3
`-ERR`, ManageSieve `BYE (TRYLATER)`, HTTP `503` with `Retry-After`; a
request over a per-account limit gets HTTP `429` with `Retry-After`.
A listener with implicit TLS (465, 993, 995, 443) closes a connection
it cannot take, since it would have to finish a TLS handshake first.

An installation set up by an earlier version loses, once, at its first
start of this one, the inbound throttles that version created and the two
per-address limits above, each only if it is still exactly as shipped;
anything an administrator made or changed stays. Upgrade every node of a
cluster before restarting any of them on the old version: an older
version creates the two throttles again whenever there are none, and
this one removes them only once. After going back to an older version
and forward again, delete the two throttles by hand. In the same way,
once, a stored value that is exactly an earlier default moves to this
version's: JMAP's 4 requests and 4 uploads at a time go, 50 MB
attachments become 20 MB, 10 messages per SMTP session become 100. Any
other value stays, and so does every other field of the same setting.
The failed sign-in ban shipped before (100 wrong passwords a day, no end
or 30 days) becomes the block for spraying above in the same way.

## Running

Hearth Mail needs no other product: a server, PostgreSQL and (advised) a
DNS resolver of its own. Two ready examples, each with PostgreSQL and
Unbound as the server's DNS resolver:

- Docker Compose: deploy/compose. Its README takes a new machine from
  nothing to a running server with its first domain and mailboxes.
- Kubernetes: the Helm chart in deploy/helm/hearth-mail (deploy/helm/README.md):
  one replica, everything in PostgreSQL, optional Prometheus metrics with a
  ServiceMonitor, and optional NetworkPolicies.

The container image runs as user 2000 and works with a read-only root:

    docker run -d --name hearth-mail --read-only --tmpfs /tmp \
      -v "$PWD/etc:/etc/hearth-mail" -v "$PWD/data:/var/lib/hearth-mail" \
      -p 25:25 -p 465:465 -p 587:587 -p 993:993 -p 995:995 -p 4190:4190 \
      -p 443:443 -p 8080:8080 \
      hearth-mail:<version>

Settings are read from `HEARTH_MAIL_*` environment variables and from the store
named in `/etc/hearth-mail/config.json`. The first start without a store opens a
setup page on port 8080.

### Stores

Hearth Mail is built, tested and run on PostgreSQL, with the data, the
search index, the message bodies and the short-lived keys all in it. That
is what the two examples set up and what every test runs on. The other SQL
stores are supported too; everything else is not.

| Store | Standing |
|---|---|
| PostgreSQL, for everything | Supported and tested |
| MySQL or MariaDB, SQLite | Supported, not tested: the server says so at start |
| RocksDB, FoundationDB | Not supported: a warning at start |
| Search in Elasticsearch or Meilisearch | Not supported: a warning at start |
| Message bodies on the file system, S3 or Azure, or sharded | Not supported: a warning at start |
| Short-lived keys in Redis, or sharded | Not supported: a warning at start |
| Read replicas, a cluster coordinator (NATS, Redis, Kafka, Zenoh) | Not supported: a warning at start |

A store written by another server: Hearth Mail opens a store as inbuxa
27.1-rc.39 left it, and its own. An older one (Stalwart before 0.16, or one
still at an in-between layout) is first upgraded with the release it came
from; the server stops at start and says so.

The release image has PostgreSQL, MySQL, SQLite, RocksDB, S3, Azure, Redis
and NATS built in; FoundationDB, Kafka and Zenoh need a build of their own.

One combination does not start: ActiveSync with a search store other than
PostgreSQL or MySQL (so SQLite, RocksDB, FoundationDB, Elasticsearch or
Meilisearch). There a message delivered just before a device's first sync
of a folder can be missing from that sync. The server says so and exits.
To run on such a store, turn ActiveSync off with `HEARTH_MAIL_ACTIVESYNC=off`.

Environment settings added by Hearth Mail:

- `HEARTH_MAIL_SIGNIN_MAX_WAIT_MINUTES` (1 to 1440, 60 when unset): the
  longest an account waits after wrong passwords from addresses it never
  signed in from (Limits, above). Any other value stops the start.
- `HEARTH_MAIL_ACTIVESYNC` (`on` or `off`; on when unset): whether ActiveSync is
  served. Off, its address is not found and Autodiscover does not offer
  it.

- `HEARTH_MAIL_HEARTH_URL` and `HEARTH_MAIL_HEARTH_KEY_FILE`: the channel to Hearth,
  for a server that belongs to a Hearth installation. The URL is Hearth's
  internal listener, the base only (`http://hearth:8081`); the file holds
  the key both sides share (Hearth's `MAIL_SERVICE_KEY_FILE`), at least 32
  characters. Both or neither: with one alone, a URL with a path, or a
  short or unreadable key, the server stops as it starts and says why.
  Without them the server runs on its own and asks Hearth nothing. The
  channel connects to Hearth directly, never through a proxy from
  `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`.
  - The spam filter asks over it whether a sender is in the recipient's
    contacts (Hearth's address books, "Other contacts" and directory), and
    mail from a known sender skips the spam folder. Answers are kept five
    minutes; a lookup waits at most 300 ms, and one that fails counts as
    "not known" and is logged (`spam.contacts-lookup-error`). The spam
    settings' "Trust contacts" switch turns the check off; "Learn ham from
    contacts" trains the filter on such mail.
  - Mail programs sign in with a Hearth app password. When a password
    isn't one this server holds, IMAP, POP3, SMTP submission, ManageSieve,
    ActiveSync and JMAP (with a password) ask Hearth whether it is an app
    password with the Mail scope, and for which mailbox. The mailbox must
    already exist here, and be the one signed in as; a sign-in never makes
    an account. Such a session reaches mail only, never the management
    API, API keys, app passwords, the password or the account's settings,
    even for an administrator. A yes is kept five minutes per protocol (as
    a keyed digest, never the password), so a revoked app password stops
    working within that time; a no is never kept. The account's own
    password is checked first and Hearth never hears of it. Hearth's "no"
    counts toward the ban for repeated failed sign-ins like any wrong
    password. When Hearth can't be reached within 2 seconds, or its own
    lockout holds the sign-in back, the mail program is told to try again
    later (IMAP `[UNAVAILABLE]`, SMTP 454, HTTP 503) and nobody is signed
    in; this is logged as `auth.hearth-unavailable`. A lockout is answered
    here for that login, password and network until its wait ends (at most
    an hour), without asking Hearth again; any other password is asked, so
    a right one is never shut out by a wrong one's wait.
  - The DAV bridge's requests name the phone's address in
    `X-Forwarded-For`, for a cloud that trusts this server as a proxy.
  - A domain's "Hearth App Passwords Only" switch (`hearthAuthOnly` on
    `x:Domain`, off by default) refuses the passwords stored here for mail
    programs in that domain, so only Hearth's answer counts. It applies
    from the next sign-in, HTTP sessions included. It is for the day
    everyone in the domain has an app password; until then leave it off
    and both work. On such a domain OAuth and external-directory tokens
    reach no mail either: the sign-in page takes a stored password or
    passkey only for an administrator's admin console, whose session there
    administers as usual but has no mail, no impersonation and adds no
    credential (password, app password, API key, passkey) to the
    administrator's own account, whichever way the console signed in.
    A console administrator is still trusted with the whole mail server
    and can turn the switch off. A master there can't sign in as someone else.
    App passwords made on this server are not affected. The switch can't
    be turned on without the channel to Hearth and the DAV bridge set for
    Hearth (below: `HEARTH_MAIL_DAV_URL` with `passthrough`, `server` and
    `leave`), so that phones there get their calendars and contacts and
    not an Exchange account that shows them empty. A server started
    without either while a domain has the switch on stops and names the
    domains and what is missing.
  - Hearth can read an account's own password hash
    (`POST /api/hearth/account-password`, with its provisioning key, from
    the private network only) so the password people already use keeps
    working once Hearth checks mail passwords. Only Argon2id hashes are
    handed out, only for accounts carrying the Hearth mark asked for, and
    never app passwords; anything else is answered "unsupported" with no
    secret. Nothing on the account changes, each read is in the audit
    log, and no log line holds the hash (docs/integration.md, "Keeping
    account passwords").
  - `HEARTH_MAIL_CONTACTS_LOOKUP_URL`, `HEARTH_MAIL_CONTACTS_LOOKUP_SECRET` and
    `HEARTH_MAIL_CONTACTS_LOOKUP_SECRET_FILE` are gone: the channel replaced
    them. A server that still has one set stops as it starts and names it.

- The DAV bridge, for ActiveSync's calendars, contacts, tasks and notes.
  Without `HEARTH_MAIL_DAV_URL` it is off and ActiveSync serves mail only. With
  it, the next three are required: the server does not start without them
  and says which is missing.
  - `HEARTH_MAIL_DAV_URL`: the cloud's CalDAV/CardDAV root
    (`https://<cloud>/remote.php/dav` for Hearth and Nextcloud). An `http`
    address is taken only with `HEARTH_MAIL_DAV_PRIVATE_NETWORK=true`.
  - `HEARTH_MAIL_DAV_AUTH`: how Hearth Mail signs in there. `passthrough`:
    with the password the device gave (for Hearth, an app password of the
    Mail scope). `app-password`: with an app password each person links on
    `/setup` (Nextcloud).
  - `HEARTH_MAIL_DAV_SCHEDULING`: who sends meeting invitations and answers.
    `server`: the cloud does (Hearth and Nextcloud both schedule); Hearth
    Mail writes the event or the answer and sends nothing. `client`: Hearth
    Mail sends the answer itself, for a cloud that only stores. With the
    wrong value an organizer gets two answers, or none.
  - `HEARTH_MAIL_DAV_MISSING_FOLDERS`: what happens when the cloud lists no
    calendar for tasks or notes. `leave`: the device has no such folder
    (Hearth, which lists its own). `create`: a "Tasks" or "Notes" calendar
    is made (Nextcloud, whose calendars hold events only).
  - `HEARTH_MAIL_DAV_PRIVATE_NETWORK` (`true` or `false`; unset is `false`):
    the cloud is on a private network with the mail server
    (`http://hearth:8080/remote.php/dav` between two containers). Hearth
    Mail then connects to private addresses only, so the passwords it
    passes on cannot leave that network, and follows no redirects.
  For Hearth: `passthrough`, `server`, `leave`. For Nextcloud:
  `app-password` (or `passthrough` on a shared directory), `server`,
  `create`. A domain with "Hearth App Passwords Only" on needs the Hearth
  values.

- `HEARTH_MAIL_CONSOLE_SIGNIN` (`own` or `hearth`, default `own`): who signs
  the admin console in (below). With `hearth`:
  `HEARTH_MAIL_CONSOLE_HEARTH_URL`, Hearth's address, and
  `HEARTH_MAIL_CONSOLE_HEARTH_KEY_FILE`, a file with Hearth's Ed25519 public
  key (PEM); and `HEARTH_MAIL_ADMIN_URL`, the console's address, is required.
  Both addresses are `https://host` with no path.

### The admin console's sign-in

One setting, `HEARTH_MAIL_CONSOLE_SIGNIN`, chooses who signs administrators in
to the console. The two ways are never open together, and a setting that
does not fit the chosen one stops the server at its start with the
reason.

- `own` (the default): the server's own sign-in page, with the
  administrator's password or passkey. Nothing of Hearth is needed or
  read. This is a server on its own.
- `hearth`: Hearth's administrators open the console from Hearth's
  Administration and are signed in with no second sign-in.
  - The console's sign-in request is sent to Hearth
    (`<HEARTH_MAIL_CONSOLE_HEARTH_URL>/api/v1/admin/mail-console/sign-in`).
    Hearth answers with a statement signed with its Ed25519 key, naming
    the mail server administrator account to sign in as, which reaches
    `/login` in `hearth_assertion` through a path on the console's host
    that the reverse proxy passes here.
  - It is taken only when its signature checks against the key, it names
    Hearth and the console's address, it is within its lifetime (at most
    60 seconds, 5 seconds' clock skew allowed), it was made for this
    request (its PKCE challenge), its one-use id has not been seen, and
    the account exists, may sign in and is an administrator. Then the
    ordinary code is issued for that account. Anything else is a plain
    refusal, never the password page.
  - The console's own password and passkey sign-in is refused, and the
    console gets no refresh token: its session lasts one access token
    (an hour unless changed), then it signs in through Hearth again.
    So a console session cannot outlast the administrator's Hearth
    session by more than that.
  - Each sign-in is logged and written to the audit log (a sign-in to
    the account, naming the Hearth administrator and the statement's
    id); each refusal is logged with its reason.
  - Mail programs, other clients, API keys and the device flow are
    unaffected. The administrator account's own password still signs in
    to those, so give it a long random one.

Hearth's side (its settings, the key pair and the reverse proxy's site
that lets only Hearth's administrators reach the console's pages) is in
Hearth's README, "Hearth Mail's admin console". deploy/compose/README.md
has the mail server's part for both ways.

No admin console ships with Hearth Mail since 2026-12-06. Upstream's
console, [inbuxa Admin](https://git.coffeylabs.org/inbuxa/inbuxa-admin),
speaks upstream's wire names, which this server no longer answers. A
server of a Hearth installation is administered from Hearth's
Administration; a server on its own through the management API (JMAP,
with an administrator's API key). The setting above still decides who may
sign a console's client in.

## Building

Builds run in a pinned toolchain container, with memory and CPU capped:

    ci/cargo.sh build -p hearth-mail --locked        # a dev build
    ci/build-image.sh                           # the release image, hearth-mail:<commit>

Outside a git checkout (a source archive), `HM_REVISION=<commit>` names
the commit for the image.

Tests: while working, run only the tests of what changed, the crate's own
and the integration suites that touch it, for example:

    ci/cargo.sh test -p activesync-proto -p activesync -p dav-client
    HM_PG=1 STORE=PostgreSql ci/cargo.sh test -p tests activesync -- --test-threads=1
    STORE=RocksDb ci/cargo.sh test -p tests activesync -- --test-threads=1   # the same on RocksDB
    HEARTH_SRC=<a Hearth checkout> STORE=PostgreSql tools/activesync/test-bridge-hearth.sh   # ActiveSync with a throwaway Hearth
    tools/activesync/test-bridge-nextcloud.sh server   # ActiveSync with a throwaway Nextcloud

A release image is tested end to end on a throwaway test bed with its own
DNS (test domains with SPF, DKIM and DMARC) and a stand-in remote mail
server: SMTP in and out with DKIM, SPF and DMARC, IMAP, POP3, JMAP and its
push, Sieve, the spam filter, big attachments, quotas, search, app
passwords, discovery, the ActiveSync device replays and a load of
concurrent clients:

    PYTHON=/path/to/venv/bin/python tools/hearth/e2e/all.sh hearth-mail:<commit>
    ci/e2e.sh hearth-mail:<commit>      # the same, where you are not root
    ci/e2e.sh build                     # the same on an image built from the checkout

The integration suites run on RocksDB and on PostgreSQL. The full suite
(every crate's unit tests and the integration suites) runs
on GitHub Actions, on demand and before a release or a switch of a live
server; every push there runs formatting, clippy, the build and the
changed crates' tests. docs/building.md has the details, and how the public
copy on GitHub is made.

## Documentation

- docs/integration.md: contacts, calendars, files and administration with
  Nextcloud and Hearth.
- docs/activesync.md: Exchange ActiveSync, Autodiscover and the device setup page.
- docs/building.md: builds, images, tests and CI.
- docs/spec/: Hearth Mail's own feature specifications, kept for the features
  that remain.

## License and credits

Free software under the [GNU Affero General Public License, version
3](./LICENSES/AGPL-3.0-only.txt).

Hearth Mail is a fork of inbuxa (Coffey Labs), which started as a fork of
Stalwart (Stalwart Labs LLC). Their copyright notices stay on every file
they cover. A few files carry code from other projects under MIT or BSD
licenses, which stays under those licenses; THIRD-PARTY.md lists it with its
notices. Stalwart is a trademark of Stalwart Labs LLC. Hearth Mail is not
affiliated with Stalwart Labs or Coffey Labs.

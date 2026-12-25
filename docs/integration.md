# Integration with Hearth

Hearth Mail is Hearth's mail server. Hearth owns the mailboxes, signs every
mail program in, and keeps contacts, calendars and files; Hearth Mail holds
and delivers the mail. This page says how the pieces meet.

The rule for every part: Hearth Mail exposes standard protocols (JMAP, IMAP,
SMTP, ManageSieve, ActiveSync) and its management API, and Hearth does the
joining. Hearth Mail calls out in one place only, the channel to Hearth
(section 1).

## Who talks to whom

    phone / Thunderbird / Apple Mail ──IMAP, SMTP, JMAP, ActiveSync──▶ Hearth Mail
              └──────────CalDAV, CardDAV──────────▶ Hearth

    Hearth (web mail) ──JMAP + push, a Hearth app password──▶ Hearth Mail
    Hearth (Administration) ──management API, an API key──▶ Hearth Mail
    Hearth ◀──the channel (/internal/mail/*, shared key)── Hearth Mail:
              every mailbox sign-in, the contacts lookup

## 1. The channel to Hearth, and the contacts lookup

The channel
- Hearth serves a small internal API for its mail server,
  `/internal/mail/*`, on a listener of its own (`INTERNAL_LISTEN`, never
  its public port). Hearth Mail is its only caller, and it is the one
  place Hearth Mail calls out: every mailbox sign-in (section 6) and the
  contacts lookup below.
- Settings: `HEARTH_MAIL_HEARTH_URL`, the listener's base without a path
  (`http://hearth:8081`; plain http is allowed, the network is private),
  and `HEARTH_MAIL_HEARTH_KEY_FILE`, a file with the key both sides share
  (Hearth's `MAIL_SERVICE_KEY_FILE`; at least 32 printable characters,
  read once at start, trimmed). Both or neither. One alone, a URL with a
  path or a user name, or a key that is short or can't be read stops the
  server as it starts, with the reason. So do the settings the channel
  replaced (`HEARTH_MAIL_CONTACTS_LOOKUP_URL`, `_SECRET`, `_SECRET_FILE`): they
  are not read as an alias, and a server that still sets one says which
  to remove.
- Every request carries `Authorization: Bearer <key>`. The key is never
  logged (it isn't in `Debug`, and HTTP errors are reported without the
  request). Hearth answers 401 to a wrong key and logs the caller.
- One HTTP client for the whole channel, its connections kept open, so a
  request costs one round trip. Redirects are not followed, and proxies
  named in the environment (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are
  not used: every request carries the key. An answer is read up to
  64 KiB; a longer one is refused as a failure.
- Code: crates/common/src/hearth (mod.rs the transport, settings.rs the
  two settings and their refusals, one file per question asked). The
  channel is made once at start (`hearth::install_from_env` in
  `BootManager::init`) and lives in `Core::hearth`; a settings reload
  keeps it and its caches.

The contacts lookup
- The spam filter trusts a sender found in the recipient's contacts
  (`X-Spam-Status: No, reason=card-exists`), as Stalwart did with its own
  address books. The contacts are Hearth's: the person's own and shared
  address books, their "Other contacts" and the directory.
- The spam settings' "Trust contacts" switch
  (`x:SpamSettings.trustContacts`) turns it off without removing the
  channel; "Learn ham from contacts"
  (`x:SpamClassifier.learnHamFromCard`) trains such mail as ham. Without
  the channel both do nothing.
- The contract: `GET {HEARTH_MAIL_HEARTH_URL}/internal/mail/contacts/known?account=<mailbox
  address>&emails=<sender>`, answered `{"known": ["<address>", ...]}`:
  the addresses asked about that Hearth knows, lowercased. `account` is
  the account's own address (its first address, which people sign in
  with), not the alias or masked address the mail reached. An account
  Hearth doesn't know gets `{"known": []}`. Code:
  crates/common/src/hearth/contacts.rs.
- When it's asked: only for mail the filter scored as spam, delivered over
  SMTP or LMTP, whose sender is verified (signed in, or the From domain
  passed DMARC), and not the recipient's own address. Nothing else waits
  on it.
- Never in the way of delivery: one answer per (account, sender) cached
  for five minutes; a 300 ms timeout; any failure (timeout, refused,
  wrong key, wrong status, bad body) means "not known", so the message is
  scored as it would be without the lookup, and one log line at warning
  level says so (`spam.contacts-lookup-error`, "Contacts lookup failed;
  scored without it", with the reason). The failure is held for the same
  five minutes, so a Hearth that is down costs each sender one wait.
- Why not CardDAV from Hearth Mail: it would need every user's app
  password stored here and an address-book query per incoming message.

### Addresses looked up as one types (ActiveSync)

- ResolveRecipients, GAL Search and Find's GAL criterion answer with
  Hearth's people search: the directory's members, the person's
  contacts and their Other contacts, best match first, as Hearth's own
  composer suggests them.
- The contract: `GET {HEARTH_MAIL_HEARTH_URL}/internal/mail/people?account=<mailbox
  address>&q=<typed>&limit=<n>`, answered `{"people": [{"name", "email",
  "kind", "photo"}]}` (Hearth's internal/mailchannel; `limit` at most 100).
  `account` is the account's own first address, as for the contacts
  lookup. A mailbox Hearth knows no owner of gets `{"people": []}`, which
  is an answer: nobody. Code: crates/common/src/hearth/people.rs and
  crates/activesync/src/commands/search.rs.
- Not cached (every keystroke asks something new); a 2.5 s limit, a
  little over Hearth's own two seconds for this answer.
- Without the channel, or when Hearth can't be reached or answers
  anything but a clear list (refused, wrong status, bad body, too slow),
  the phone gets this server's directory (`Principal/query` with the
  device's permissions), as before, and one line at error level says so
  (http.error, "Hearth's people search failed; answered from the
  directory", with the reason).

## 2. Calendar invitations

An invitation reaching Hearth Mail is delivered as the email it is, its
`text/calendar; method=REQUEST` (or REPLY, CANCEL) part untouched. Nothing
is written to any calendar by the mail server: Hearth's mail screens show
the event with Accept, Maybe, Decline, write it into Hearth's calendar and
send the iTIP reply through JMAP `EmailSubmission/set`. Standard clients
(Apple Mail with Calendar, Thunderbird, phones) act on such mail against
their own CalDAV calendar in Hearth.

Hearth Mail tags every delivered invitation with the keyword `$itip`, so
Hearth can list invitations with one query.

### The $itip keyword

- Set on mail delivered to a mailbox (SMTP, LMTP) that has a
  `text/calendar` part with a `method` parameter: an iTIP message (RFC
  5546: REQUEST, REPLY, CANCEL, COUNTER and the rest) sent by iMIP (RFC
  6047). A plain `.ics` file attached without `method` is not tagged, nor
  is mail the spam filter files as spam. Code: `is_itip_message` in
  crates/email/src/message/ingest.rs; the name is `ITIP_KEYWORD` in
  crates/types/src/keyword.rs.
- Why this name: `$` keywords are the client-agreed kind (RFC 5788 lists
  `$Forwarded`, `$Junk`, `$MDNSent`...), and "iTIP" is the standard's own
  name for scheduling messages. Nothing else in the registry uses it.
- An ordinary keyword: IMAP shows it as a flag (`FETCH FLAGS`), finds it
  with `SEARCH KEYWORD $itip`, and a client may remove it with
  `STORE -FLAGS ($itip)` (for "handled"); JMAP has it in `keywords` and
  finds it with the filter `{"hasKeyword": "$itip"}`.
- Cheap to search: keyword queries are answered from the per-account
  message cache in memory (one bit mask per message), with no store read
  and no index to maintain. Measured on the throwaway proof: see
  docs/progress.md.
- Hearth: lists invitations with `Email/query` and
  `{"inMailbox": <inbox>, "hasKeyword": "$itip"}`, reads their calendar
  part, and may remove the keyword once the person answered, so the list
  holds only open invitations.

## 3. Attachments from and to files

Hearth attaches from its files by reading the file and uploading it
(`POST /jmap/upload/{accountId}/`), server to server, and saves to files
with `GET /jmap/download/{accountId}/{blobId}/{name}`. Hearth Mail needs
nothing special for either: uploads and downloads are standard JMAP,
limited by its upload quota and size settings.

## 4. Administration in Hearth

Hearth's Administration reads and changes Hearth Mail through its
management API (the JMAP `x:` objects), with an API key kept in Hearth's
secrets: accounts and their mail quotas, domains, the queue, delivery and
DMARC reports, the weekly digest. Creating a person in Hearth creates the
mail account (`x:Account/set`) in the same step, and removing one removes
it. There is no admin console on the mail server.

An API key administers and reads no mail: its session has the account's
permissions without the mail ones. It is how Hearth, and an operator in an
emergency, reach the management API. The first administrator's key comes
from the setup of a new store (`x:Bootstrap`), the way in from then on;
the recovery administrator (`HEARTH_MAIL_RECOVERY_ADMIN`, honoured only in
recovery mode or before there is a store) is the break-glass one.

### The daily sending limit (Hearth's Limits screen)

An account may send to so many recipients in 24 hours, counted as Gmail
counts them: every recipient of every message it submits, by SMTP
submission or JMAP EmailSubmission, this server's own mailboxes
included. Two settings, both through the management API with Hearth's
key:

- The server's default: object `x:Email` (a singleton, id `singleton`),
  property `maxDailyRecipients`, an unsigned integer from 1 to
  1,000,000; 500 when never set. Read with `x:Email/get` `{"ids":
  ["singleton"], "properties": ["maxDailyRecipients"]}`, write with
  `x:Email/set` `{"update": {"singleton": {"maxDailyRecipients":
  2000}}}`. It applies at once to every account without its own.
- An account's own: object `x:Account` (a user account), property
  `quotas`, key `maxDailyRecipients`, the same range. Set it with
  `x:Account/set` `{"update": {"<id>": {"quotas/maxDailyRecipients":
  1000}}}` and remove it with `null` to go back to the default. Write
  the key alone: `{"quotas": {...}}` replaces the whole map, the
  account's disk quota (`maxDiskQuota`) included. Group accounts ignore
  it.

A value outside the range is refused: `notUpdated`, type
`validationFailed`, its `validationErrors` naming `maxDailyRecipients`
(or `quotas`) with the minimum 1 or the maximum 1000000. Over the
limit, a message is refused whole and none of its recipients count: SMTP
answers `550 5.4.5 Daily sending limit reached (500 recipients a day);
try again later`, JMAP's `EmailSubmission/set` a SetError of type
`overQuota` with the same words. A recipient stops counting between 24
and 25 hours after it was sent. Refusals are logged as
`smtp.daily-send-limit`.

### Forwarding a mailbox

`hearth-mail:MailForward` (capability `urn:hearth-mail:jmap`), with
Hearth's key: its id is the account's. `/get` with `ids: null` lists every
account that forwards: `id`, `to` (one address, lower case) and `keepCopy`.
`/set` with `{"update": {"<account id>": {"to": "...", "keepCopy": true}}}`
sets it, `{"destroy": ["<account id>"]}` ends it; there is no create. It
takes `sysAccountGet` and `sysAccountUpdate`. Refused (`invalidProperties`,
with the reason): no single address, or one of the account's own. Spam is
not forwarded and stays in Junk. A server from before 2026-12-26 answers
`unknownMethod`.

### What else Administration reads and writes

- What waits: `x:QueuedMessage`; `nextRetry` set to now tries a message
  again, destroy cancels it.
- What happened to a message: `x:Trace` (`/query` with `text`, an address
  or a domain, `kind: "any"` and the timestamp comparisons). A trace holds
  the subject; Hearth never shows it.
- Who is shut out: `x:BlockedIp` and `x:AllowedIp`.
- What others see of the server: `hearth-mail:DeliverabilityReport`.
- For everyone's spam: `x:SpamSettings` (`enable`, `scoreSpam`), and two
  lookup lists of Hearth's own (`x:MemoryLookupKey`, namespaces
  `hearth-blocked-senders` and `hearth-allowed-senders`) read by two rules
  it makes (`HEARTH_BLOCKED_SENDER`, `HEARTH_ALLOWED_SENDER`).
- Deleted mail: `x:DataRetention` `archiveDeletedItemsFor`, and
  `x:ArchivedItem` with the account's id.
- The catch-all: `x:Domain` `catchAllAddress`.

## 4b. Calendars, contacts and tasks on phones

ActiveSync's DAV bridge (docs/activesync.md) pointed at Hearth, as step 5
of Hearth's docs/mail-integration.md has it:

    HEARTH_MAIL_DAV_URL=http://hearth:8080/remote.php/dav
    HEARTH_MAIL_DAV_PRIVATE_NETWORK=true

- The two servers share one private network (deploy/compose's
  docker-compose.dav.yml, the Helm chart's `dav` values) and Hearth Mail
  reaches Hearth there by name. Over the internet the address is `https`
  and the last setting is left out.
- The phone's password is a Hearth app password of the Mail scope: Hearth
  Mail checks it with Hearth for mail and passes it on for the rest.
- Each request the bridge makes for a phone says the phone's address in
  `X-Forwarded-For` (dav-client `for_client`). Hearth trusts it only from
  the shared network (its TRUSTED_PROXIES lists that subnet), and then
  counts a wrong password against the phone's network and shows the
  phone, not this server, as the password's last use (2026-12-07).
- Hearth is the one scheduling agent: it sends meeting invitations and
  answers, Hearth Mail's bridge sends none.
- Hearth lists the folders; Hearth Mail makes nothing there. Hearth syncs
  no notes with phones, so a phone has no notes folder.

## 5. Discovery

So that clients set up with only an email address find their way: Hearth
Mail's autoconfig, Autodiscover (POX, SOAP and JSON), SRV and MTA-STS
records for mail. The autoconfig documents offer password sign-in only.

## 6. Sign-in

### Every mail program signs in with a Hearth app password

A person makes an app password in Hearth with the Mail scope and gives it
to Thunderbird, Apple Mail or a phone. Hearth Mail holds no password that
opens mail, so it asks Hearth, every time unless a yes for the same login,
password and protocol was given in the last minutes:

    POST {HEARTH_MAIL_HEARTH_URL}/internal/mail/auth
    Authorization: Bearer <key>
    {"login": "<the mailbox's own address>", "secret": "<as typed>",
     "protocol": "imap|smtp|pop3|sieve|activesync|jmap", "remoteIp": "<client>"}

    200 {"account": "<mailbox address>", "scopes": ["mail"]}
    401 {"error": "invalid"}
    429 {"error": "locked"}        with Retry-After

This is every sign-in with a user name and password from a mail program:
IMAP, POP3, SMTP submission (PLAIN and LOGIN), ManageSieve, and HTTP Basic
on the paths mail programs use (ActiveSync and its Autodiscover, and
JMAP's API, session, upload, download and push). Bearer tokens
(OAUTHBEARER, XOAUTH2) are not offered on the mail protocols.

Hearth knows a mailbox by its own address, never by an alias. A typed
login that is an alias of a person's mailbox here (the address it had
before it was renamed, which phones and mail programs set up then go on
sending) is therefore asked about by the mailbox's own address, and
ActiveSync's bridge signs in to Hearth's CalDAV and CardDAV with that
address too. All of a mailbox's addresses count as one for Hearth's
lockout and the one kept here. A login that is no person's here is asked
about as it was typed: Hearth counts those tries as well.

1. A yes Hearth gave for the same login, password and protocol in the
   last five minutes is used as it stands. The protocol is part of the
   key: a yes for IMAP never opens an HTTP session, and each protocol asks
   Hearth once. Over HTTP the server's own sign-in cache, keyed on the
   Authorization header, then answers later requests on any of the mail
   programs' paths.
2. Otherwise Hearth is asked. On 200 the account named must be an
   existing person's account here (no account is ever made by a sign-in;
   a name this server doesn't have, or a group, is a failed sign-in and is
   logged), the answer must carry the `mail` scope, and the typed login
   must be an address of that same account here (its own or an alias). A
   login that is a group's or a list's address, or that nobody has here,
   is refused whatever Hearth says: logins are mailbox addresses. The
   session reaches mail only: reading, writing and sending mail over every
   mail protocol and the mail parts of JMAP, cut down to what the account
   itself may do. It never opens the management API, API keys, the
   account's settings, or impersonation, even for an administrator. The
   audit log names it `hearthAppPassword`.

The password stored on an account (Hearth sets one when it makes a
mailbox) signs nothing in, and neither does an app password made on this
server by an earlier version: a mail program that sends one gets Hearth's
answer for it. `user%master` is a login like any other: no one signs in as
someone else.

What each answer does:

| Hearth says | The mail program gets |
|---|---|
| 200 | signed in |
| 401 `invalid` | wrong password (IMAP `[AUTHENTICATIONFAILED]`, SMTP 535, HTTP 401) |
| 429 `locked` | try again later (IMAP `[UNAVAILABLE]`, POP3 `[SYS/TEMP]`, ManageSieve `TRYLATER`, SMTP 454, HTTP 503 with the remaining wait as Retry-After), logged as `auth.sign-in-wait` |
| no answer in 2 s, any other status (a redirect too), 401 for the channel's key, 64 sign-ins already waiting for Hearth | the same temporary failure, logged as `auth.hearth-unavailable` |

A server without the channel signs no mailbox in: every such sign-in is a
failed one, logged with the reason. It still receives and delivers mail,
so a copy started apart from the live Hearth (a restore test) holds and
takes mail but lets nobody read it.

A lockout is kept here for the Retry-After Hearth sent (60 seconds when it
sent none; always between 1 second and 1 hour, whatever the header says):
until it ends the same login and password from that network, whatever
the protocol, is answered here without asking Hearth, so a client
repeating a held-back password is not passed on. Any other password is
asked: Hearth holds back a wrong app password, never the login, and a
right one always signs in (kept per login, one revoked password still on
a phone refused that phone's new one for an hour, 2026-12-07). The
network is the client's IPv4 address, or its IPv6 /64, as Hearth counts
it: the same login from another network is asked as usual, so one
address guessing at a login doesn't shut the person's phones out
elsewhere. At most 64
sign-ins wait for Hearth at once; the next is the temporary failure at
once. Nothing here counts a mailbox's wrong passwords: Hearth's own lockout
does, per account. A Hearth that can't be asked (unreachable, too slow,
a 5xx, its key refused) never counts either, so an outage or a restart of
Hearth bans none of the mail programs signing in meanwhile, many behind
one NAT. Nothing is a fallback: Hearth being away never signs anyone in.

The cache holds an HMAC (with a random key made at each start and never
stored) of the protocol, login and secret, and the account; never the
secret. Only a yes is kept, for five minutes, in at most 4 MiB. Hearth
ends it sooner: when one of a person's app passwords is revoked, or the
person is disabled or deleted, it calls `POST /api/hearth/end-sign-ins`
for each of their mailboxes (below), and every yes naming the mailbox is
forgotten, its cached tokens and HTTP sign-ins dropped and its push
sessions (IMAP IDLE, ActiveSync Ping, JMAP event streams) ended, here and
on every node. Any change to the account here that drops its token (its
credentials, as Hearth sets a new password on a departed person's kept
mailbox) forgets the yeses as well. The next sign-in or request of every
program asks Hearth again; a revoked password is refused at once on every
protocol. A yes still on its way when the word came (a sign-in that
asked just before the revoke) opens that one sign-in and is never kept:
every end of sign-ins is counted, each remembered yes (the channel's and
the HTTP sign-in cache's) carries the count from before it was asked, and
one older than the mailbox's last end is not reused. Without that word
(Hearth down at the time) it stops when its entry runs out, five minutes
at most. Every other session the mailbox has open (IMAP outside IDLE,
POP3, ManageSieve, a WebSocket) ends at its next command, told to sign in
again; so does one whose account lost a permission, group or share the
session has (`Server::assert_session_current`). Without the word an open
session goes on: the five minutes are for the next sign-in, not for it.

    POST /api/hearth/end-sign-ins
    Authorization: Bearer <Hearth's provisioning key>
    {"account": "<the mailbox's own address>"}

    204                              done, or no account has that address
    400 {"error": "bad_request"}     no address, not a JSON object, over 1 KiB
    401 {"error": "unauthorized"}    no key, a wrong key, or a key that may not change accounts
    404 {"error": "not_found"}       no channel to Hearth, or a caller outside the private network
    405 {"error": "method_not_allowed"}

Other ways in, none of them to a mailbox:

- An API key (HTTP Bearer) signs its account in to the management API,
  with the key's permissions less the mail ones.
- The recovery administrator, only in recovery mode or before there is a
  store, administers the server. It is the one session that impersonation
  and fetching any blob let into a mailbox.
- Impersonation and fetching any blob reach no mailbox otherwise: through
  them, only the account itself (with a Hearth app password) or a real
  member of it opens its mailbox, its blobs and the queued messages it
  sent or that are addressed to it.
- A user name and password on any other HTTP path (the management API)
  is refused unless it is the recovery administrator's.

`hearthAuthOnly` on `x:Domain` is always on and nothing here reads it:
it stays because Hearth reads it to know its app passwords open the
domain's mailboxes. A domain stored with it off is switched on once at
start; setting it off is refused.

### Keeping account passwords: Hearth reads the stored hash

For a mailbox that had a password of its own before Hearth checked every
sign-in. Each person's existing account password keeps working: Hearth reads the account password's stored hash once and keeps
it as one ordinary Mail app password of the matching person, checked with
the same algorithm. Nobody learns the password, and nothing changes here.

    POST /api/hearth/account-password
    Authorization: Bearer <Hearth's provisioning key>
    {"account": "<the mailbox's own address>",
     "externalId": "hearth:<instance>:<person>"}

    200 {"account": "ann@example.org", "format": "argon2id",
         "hash": "$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>"}
         (and "expiresAt": "<RFC 3339>" when the password has an expiry
          still to come)
    200 {"account": "ann@example.org", "format": "unsupported",
         "reason": "format|second_factor|allowed_ips|expired|several"}
    200 {"account": "ann@example.org", "format": "none"}
    400 {"error": "bad_request"}     missing field, empty mark, not JSON, over 4 KiB
    401 {"error": "unauthorized"}    no key, a wrong key, or a key that may not change accounts
    403 {"error": "refused"}         see below; one answer for every reason
    404 {"error": "not_found"}       no channel to Hearth, or a caller outside the private network
    405 {"error": "method_not_allowed"}
    503 {"error": "unavailable"}     the audit log could not be written; nothing handed out

- Only Hearth's provisioning key reads it: an API key of a server-wide
  administrator (no tenant) that may read and change accounts
  (`sysAccountGet`, `sysAccountUpdate`). Such a key can already set a new
  password, so the export gives it nothing new.
- Only on a server with the channel to Hearth (`HEARTH_MAIL_HEARTH_URL`,
  `HEARTH_MAIL_HEARTH_KEY_FILE`), and only from a private address (loopback,
  RFC 1918, unique local, link local). Elsewhere the path is unknown. The
  caller is the one the listener settled on, except that a connection
  from a trusted proxy (`HEARTH_MAIL_HTTP_TRUSTED_PROXIES`) carrying its
  forwarding header is the client the header names, whether or not the
  listener reads the header for its limits (`useXForwarded`): behind a
  reverse proxy every connection comes from the proxy's private address,
  and the proxy's own address must never let the internet in. The same
  for `end-sign-ins`. The public proxy should still not pass
  `/api/hearth/` on.
- Only for a person whose account carries exactly the mark asked for
  (`externalId`, set by Hearth's provisioning or reconcile). No mark,
  another mark (another person, another Hearth instance, the old
  `hearth:<id>` form), a group, an alias or an unknown address: `403
  refused`; the reason is in the audit log only.
- Only the account's own password, never an app password or API key
  (those named "Hearth" are provisioning's own, and Hearth makes its own
  again).
- Only Argon2id in the form this server writes (`$argon2id$...`, PHC with
  salt and hash). Anything else, plain text included, is `unsupported`
  with `reason: "format"` and no secret. A password with a one-time code,
  an address restriction, an expiry already passed, or a second account
  password is `unsupported` too (an app password could not keep those);
  Hearth lists such accounts for its administrator.
- Read only: the account, its credentials and its caches are not changed.
- Every call that passes the key is in the audit log (`export`, on the
  account), with the mark and the format, never the hash; an export whose
  record can't be written is not made. The answer is `no-store` and goes
  out as a binary body, which the HTTP trace prints as `[binary data]`:
  no log line holds the hash.

### Web mail and push

Hearth's mail screens sign in to a mailbox over JMAP with a Mail app
password of Hearth's own for that mailbox, like any mail program, and keep
one JMAP EventSource (or WebSocket) per signed-in person for push. There
is no OAuth sign-in on the mail server.

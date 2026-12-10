# Integration with Nextcloud and Hearth

Status: sections 1b (the channel to Hearth and the contacts lookup on
it), 2 (the $itip keyword) and 6 (mail programs sign in with a Hearth app
password) are built; the rest is a plan. Since
2026-11-25 the plan for Hearth is native integration, with
Hearth as the one place for calendars, contacts, files, sign-in and
search: Hearth's docs/mail-integration.md (invitations into Hearth
Calendar on arrival, contacts and the directory from Hearth, app passwords
checked by Hearth, ActiveSync's DAV bridge pointed at Hearth). The
Nextcloud parts below stay for installations without Hearth. Hearth Mail serves mail only; contacts,
calendars and files live in Nextcloud (cloud.example.org) now and in Hearth
later. This page says how the pieces meet. Each part works with Hearth Mail
alone too: a standard mail client never needs any of it.

The rule for every part: Hearth Mail exposes standard protocols (JMAP, IMAP,
SMTP, ManageSieve) and its management API; the cloud side (Tidings in
Nextcloud, Hearth's mail screens) does the joining. Hearth Mail itself calls
out in one place only, the channel to Hearth (section 1b), and only when
it's configured to.

## Who talks to whom

![Mail apps and web mail reach Hearth Mail for mail and the cloud for calendars, contacts and files; Hearth Mail asks Hearth, over the channel, for the contacts lookup](img/integration.svg)

    phone / Thunderbird / Apple Mail ──IMAP, SMTP, JMAP──▶ Hearth Mail
              └──────────CalDAV, CardDAV──────────▶ Nextcloud or Hearth

    Tidings (in Nextcloud) ──JMAP + push (OAuth)──▶ Hearth Mail
              └──OCP Contacts / Calendar / Files (in-process)──▶ Nextcloud

    Hearth ──JMAP + push, management API──▶ Hearth Mail
    Hearth ◀──the channel (/internal/mail/*, shared key)── Hearth Mail
              └──its own contacts, calendar, files

## 1. Contacts for recipient autocomplete

a. In the mail apps (no server change)
- Tidings already does this: `lib/Service/ContactsService.php` searches the
  user's own Nextcloud address books through `OCP\Contacts\IManager`
  (FN, EMAIL, NICKNAME, ORG; the system address book left out), and saves
  senders to them. Nothing changes.
- Hearth's mail screens (roadmap phase 3) ask Hearth's contacts service
  directly, in-process, the same way; there is no CardDAV hop inside Hearth.
- Standard clients use their own CardDAV account against Nextcloud or
  Hearth (phones, DAVx5, Thunderbird's address book). Hearth Mail's
  Thunderbird autoconfig can point them there (section 5).
- Recently used addresses not in any address book: Tidings and Hearth can
  add them from the user's Sent mail (JMAP `Email/query` on the Sent
  mailbox, `to`/`cc` properties), cached on their side.

b. In Hearth Mail itself: the channel to Hearth, and the spam filter's
contacts lookup on it. Built.

The channel
- Hearth serves a small internal API for its mail server,
  `/internal/mail/*`, on a listener of its own (`INTERNAL_LISTEN`, never
  its public port). Hearth Mail is its only caller. It is the one place
  Hearth Mail calls out, and later steps of Hearth's
  docs/mail-integration.md use the same channel (sign-in checks, delivery
  events, people lookups).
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
- Nextcloud: the Tidings endpoint that answered the earlier lookup
  (`/apps/tidings/api/contacts/known`, branch `contacts-known`) is no
  longer asked by Hearth Mail. An installation without Hearth has no
  contacts override.
- Why not CardDAV from Hearth Mail: it would need every user's app
  password stored here and an address-book query per incoming message.

## 2. Calendar invitations

Since the removal, an invitation reaching Hearth Mail is delivered as the
email it is, its `text/calendar; method=REQUEST` (or REPLY, CANCEL) part
untouched. Nothing is written to any calendar by the mail server.

- Standard clients (Apple Mail with Calendar, Thunderbird, phones) already
  act on such mail against their own CalDAV calendar.
- Tidings: when a message has a `text/calendar` part (JMAP `Email/get`
  with `bodyStructure` and the part's blob), show the event with Accept,
  Maybe, Decline. On a choice:
  1. write it into the user's Nextcloud calendar with
     `OCP\Calendar\IManager::handleIMipRequest` / `handleIMipReply` /
     `handleIMipCancel` (Nextcloud's own iMIP handling, which matches the
     UID and updates an existing event);
  2. send the iTIP reply (`METHOD:REPLY`, the attendee's PARTSTAT) to the
     organizer as a mail through JMAP `EmailSubmission/set`, from the
     identity the invitation was addressed to.
  Replies arriving for events the user organised go through
  `handleIMipReply` the same way, which updates the attendee's status.
- Hearth (phase 2 calendar, phase 3 mail): the same flow against Hearth's
  calendar service, in Go; the parsing and the reply builder are shared by
  the mail screens and Hearth's calendar (which sends its own invitations
  through Hearth Mail's SMTP submission or JMAP).
- Hearth Mail tags every delivered invitation with the keyword `$itip`
  (built; see "The $itip keyword" below), so the apps can list
  invitations with one query and need not read every message's structure.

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
- Tidings and Hearth: list invitations with `Email/query` and
  `{"inMailbox": <inbox>, "hasKeyword": "$itip"}`, read their calendar
  part as now, and may remove the keyword once the person answered, so the
  list holds only open invitations.

## 3. Attachments from and to files

- Attach from files. Tidings: the Nextcloud file picker, then the server
  reads the file (`OCP\Files\IRootFolder`) and uploads it to Hearth Mail
  (`POST /jmap/upload/{accountId}/`), so the bytes never go through the
  browser; the blob id goes into the draft's `attachments`. Over the
  attachment size limit, a Nextcloud share link goes into the body
  instead. Hearth: the same from its file service, server to server.
- Save to files. JMAP `GET /jmap/download/{accountId}/{blobId}/{name}`
  from the server side, written into the chosen folder.
- Hearth Mail needs no change for either: uploads and downloads are
  standard JMAP, already limited by its upload quota and size settings.

## 4. One admin view in Hearth (optional)

- Hearth's admin screens read and change Hearth Mail through its
  management API (the same JMAP `x:` objects the console uses), with an API
  key kept in Hearth's secrets: accounts and their mail quotas, domains,
  the queue, delivery and DMARC reports, the weekly digest.
- Creating a person in Hearth can create the mail account (`x:Account/set`)
  in the same step, and removing one removes it (Hearth Mail's own
  account removal does the rest).
- Everything else stays in Hearth Mail's console, linked from Hearth: it is
  complete and already maintained with the server.
- Sessions per person (list, sign out one device) need upstream's #435
  (OAuth grant registry), on our list in docs/decisions.md.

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

## 4b. Calendars, contacts, tasks and notes on phones (built)

ActiveSync's DAV bridge (docs/activesync.md) pointed at Hearth, as step 5
of Hearth's docs/mail-integration.md has it:

    HEARTH_MAIL_DAV_URL=http://hearth:8080/remote.php/dav
    HEARTH_MAIL_DAV_AUTH=passthrough
    HEARTH_MAIL_DAV_SCHEDULING=server
    HEARTH_MAIL_DAV_MISSING_FOLDERS=leave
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
- Nextcloud stays supported with its own values (`app-password`, `server`,
  `create`) until the plan's last step removes it.

## 5. Discovery

So that clients set up with only an email address find all three:

- Mail: Hearth Mail's autoconfig, autodiscover, SRV and MTA-STS records, as
  now.
- Calendars and contacts: Hearth Mail's Thunderbird autoconfig can list the
  cloud's CalDAV and CardDAV (`<addressBook>`, `<calendar>` entries), and
  `/.well-known/caldav` and `/.well-known/carddav` on the mail host can
  redirect to it. One setting, the cloud's DAV base URL
  (`https://cloud.example.org/remote.php/dav/` for Nextcloud), off when
  empty. The SRV records `_caldavs._tcp` and `_carddavs._tcp` would then
  point at the cloud's host, written by the automatic DNS the same way.

## 6. Sign-in and push

### Mail programs sign in with a Hearth app password

Built (2026-12-04), on the channel of section 1b. A person makes an app
password in Hearth with the Mail scope and gives it to Thunderbird, Apple
Mail or a phone. Hearth Mail doesn't hold it, so it asks:

    POST {HEARTH_MAIL_HEARTH_URL}/internal/mail/auth
    Authorization: Bearer <key>
    {"login": "<as typed>", "secret": "<as typed>",
     "protocol": "imap|smtp|pop3|sieve|activesync|jmap", "remoteIp": "<client>"}

    200 {"account": "<mailbox address>", "scopes": ["mail"]}
    401 {"error": "invalid"}
    429 {"error": "locked"}        with Retry-After

How a sign-in with a user name and password is decided (IMAP, POP3, SMTP
submission, ManageSieve, and HTTP Basic on the paths mail programs use:
ActiveSync and its Autodiscover, and JMAP's API, session, upload,
download and push). Every other HTTP path (the management API, SCIM, the
sign-in pages) never asks Hearth.

1. A yes Hearth gave for the same login, password and protocol in the
   last five minutes is used as it stands. The protocol is part of the
   key: a yes for IMAP never opens an HTTP session, and each protocol asks
   Hearth once. Over HTTP the server's own sign-in cache, keyed on the
   Authorization header, then answers later requests on any of the mail
   programs' paths, so a client using ActiveSync and JMAP with one
   password is announced to Hearth under the first.
2. Otherwise the password is checked here as on a server without Hearth:
   the account's stored password with its second factor, the domain's
   directory, an app password made on this server. If it is right, Hearth
   is not asked.
3. Only if that refuses is Hearth asked. On 200 the account named must be
   an existing person's account here (no account is ever made by a
   sign-in; a name this server doesn't have, or a group, is a failed
   sign-in and is logged), the answer must carry the `mail` scope, and
   the typed login must be an address of that same account here (its own
   or an alias). A login that is a group's or a list's address, or that
   nobody has here, is refused whatever Hearth says: logins are mailbox
   addresses. The session reaches
   mail only: reading, writing and sending mail over every mail protocol
   and the mail parts of JMAP, cut down to what the account itself may
   do. It never opens the management API, the registry, API keys, app
   passwords, the account's password or settings, or impersonation, even
   for an administrator. The audit log names it `hearthAppPassword`.
4. With `hearthAuthOnly` on the account's own domain or on the domain of
   one of its aliases (one rule for sign-ins, sessions and the cache
   drop below; a login on such a domain that nobody has counts too),
   step 2 is skipped for
   stored passwords and directories: only Hearth's answer counts.

What each answer does:

| Hearth says | The mail program gets | Counted toward the failed sign-in ban |
|---|---|---|
| 200 | signed in | no |
| 401 `invalid` | wrong password (IMAP `[AUTHENTICATIONFAILED]`, SMTP 535, HTTP 401) | yes, like a wrong password |
| 429 `locked` | try again later (IMAP `[UNAVAILABLE]`, POP3 `[SYS/TEMP]`, ManageSieve `TRYLATER`, SMTP 454, HTTP 503 with the remaining wait as Retry-After), logged as `auth.sign-in-wait` (until 2026-12-10 as `auth.hearth-unavailable`, which read as an outage) | once, when Hearth announces it |
| no answer in 2 s, any other status (a redirect too), 401 for the channel's key, 64 sign-ins already waiting for Hearth | the same temporary failure, logged as `auth.hearth-unavailable` | no |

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
once. A Hearth that can't be asked (unreachable, too slow, a 5xx, its
key refused) never counts toward the ban, even after a stored password
was refused in step 2: that password may be a good app password, and an
outage or a restart of Hearth must not ban the addresses of the mail
programs signing in meanwhile, many behind one NAT. The price: wrong
stored passwords tried during an outage aren't counted either. Nothing is a
fallback: Hearth being away never signs anyone in, and never makes a
stored password work on a `hearthAuthOnly` domain.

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
protocol. Without that word (Hearth down at the time) it stops when its
entry runs out, five minutes at most. An IMAP connection open and busy
outside IDLE keeps its session until it closes.

    POST /api/hearth/end-sign-ins
    Authorization: Bearer <Hearth's provisioning key>
    {"account": "<the mailbox's own address>"}

    204                              done, or no account has that address
    400 {"error": "bad_request"}     no address, not a JSON object, over 1 KiB
    401 {"error": "unauthorized"}    no key, a wrong key, or a key that may not change accounts
    404 {"error": "not_found"}       no channel to Hearth, or a caller outside the private network
    405 {"error": "method_not_allowed"}

`hearthAuthOnly` also covers the server's own sign-ins, so a stored
password or an OAuth token is no way to mail on such a domain. "Such an
account" below is one with its own address or an alias there:

- The OAuth sign-in page refuses a stored password or a passkey for every
  client except the admin console's built-in client (`hearth-mail-admin`, whose
  code goes only to its registered redirect), and for that one only an
  administrator. The device flow signs nobody in on such a domain.
- The console's session there has the account's permissions without the
  mail ones and without the ways around them: no impersonation, no
  reading a stored blob by its hash, and no API key or app password made
  for oneself. This is the same whether the console signed in with a
  password or passkey or through Hearth (`HEARTH_MAIL_CONSOLE_SIGNIN=hearth`).
  An administrator there still runs the server from the console: creates
  and changes accounts (what may be granted to them is judged by the
  administrator's own permissions less impersonation, fetching any blob,
  and reading journals or legal-hold exports, counting the roles a role
  includes and the default roles), resets other people's passwords, sees
  domains and the queue. The console adds or changes no credential of
  the administrator's own account (password, app password, API key,
  passkey), and reads and sends no mail itself: that takes a Hearth app
  password. The console administrator is a trusted administrator of the
  mail server all the same: the console can turn the domain's switch off,
  and set up server-wide objects such as journals, legal holds and system
  Sieve scripts. Moving an account's own domain, disabling or removing its
  alias on the switched domain, adding an account from another domain as
  a member of a group there, exporting a legal hold that covers the
  mailbox, or locking the account with a delegate likewise reach that
  mail without Hearth: they are trusted administrators' actions, and the
  audit log records them.
- Impersonation and fetching any blob never reach an account the switch
  covers, whoever holds them (an administrator of another domain too):
  over JMAP, IMAP and downloads alike, its mailbox, its blobs and the
  queued messages it sent or that are addressed to it open only to the
  account itself or a real member of it. The recovery administrator is
  the one exception.
- An OAuth token for an account on such a domain is checked when it is
  used, whenever it was issued: the console's token of an administrator
  gets the console session above, every other token is refused. A
  refresh token from before the switch therefore brings no mail back.
- A bearer token from an external directory (OIDC) for an account on such
  a domain is refused.
- HTTP Basic with a stored password on a path that isn't a mail
  program's is refused.
- Signing in as someone else with a master password (`user%master`) is
  refused when the account signed in as is such an account, whatever the
  master's domain, and when the master is one. The recovery administrator
  is the one exception.
- No new app password or API key of this server is made for such an
  account, by any session (`x:AppPassword`, `x:ApiKey`, or credentials
  in `x:Account`).
- Switching `hearthAuthOnly` either way drops the HTTP sign-ins cached
  for every account with its own address or an alias in the domain, so every HTTP session (JMAP, ActiveSync, the
  console) signs in again under the new rule on its next request. IMAP,
  POP3 and ManageSieve connections already open stay open until they
  close, as with any password change.
- Not touched: app passwords made on this server and API keys made before
  the switch, and the recovery administrator.

`hearthAuthOnly` can't be turned on while the channel to Hearth isn't set,
nor while the DAV bridge isn't set for Hearth (`HEARTH_MAIL_DAV_URL` with
`HEARTH_MAIL_DAV_AUTH=passthrough`, `HEARTH_MAIL_DAV_SCHEDULING=server` and
`HEARTH_MAIL_DAV_MISSING_FOLDERS=leave`): the change is refused with the
reason, naming what is missing. Without the bridge a phone there signs in
with its app password and gets an Exchange account whose calendars and
contacts stay empty. Turning the switch off always works. A server
started without the channel or the bridge while a domain has it on stops
at start, naming the domains and what is missing, rather than refuse
everyone there or hand phones empty calendars: start it with both, and
turn the switch off first if either is to go.

### Keeping account passwords: Hearth reads the stored hash

Built (2026-12-05) for the day a domain's mail passwords move to Hearth
(`hearthAuthOnly`). Each person's existing account password keeps
working: Hearth reads the account password's stored hash once and keeps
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
  address is the one the listener settled on, after `X-Forwarded-For`
  only when a trusted proxy is configured; the public proxy should not
  pass `/api/hearth/` on.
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

### Web clients and push

- Tidings signs in with OAuth (client `tidings-cloud-example-org`) and keeps
  the refresh token. On a domain with `hearthAuthOnly` on that no longer
  opens mail: the sign-in page refuses the stored password for it, and a
  token it already holds is refused when used (section 6, above).
- Hearth (phase 3, roadmap): signing in to Hearth opens the mailbox. Hearth
  is an OAuth client of Hearth Mail like Tidings; the first time, the
  person authorises it once; afterwards Hearth refreshes the token. Later
  both can trust the same Zitadel (Hearth Mail supports OIDC providers) so
  even that one step goes.
- Push: Hearth keeps one JMAP EventSource (or WebSocket) per signed-in
  person and forwards state changes on its own event stream to every tab;
  Tidings keeps its own.

## Order

1. Section 5 (discovery) and 2 (invitations in Tidings): the two things
   people notice first after the removal. Done on the Hearth Mail side:
   the `$itip` keyword.
2. Section 3 in Tidings.
3. Section 1b: built on the channel to Hearth (2026-12-04); the Tidings
   endpoint it replaced is not used. Section 4 with Hearth's phases 2
   and 3.

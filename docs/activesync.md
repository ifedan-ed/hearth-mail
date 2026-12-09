# Exchange ActiveSync and Autodiscover

Status: built (steps 1 to 6; see "Steps" for what is proven), approved by the maintainer on 2026-11-23 ("Exchange ActiveSync 14.1
and 16.1: mail, calendars, contacts, tasks and notes, with push through
Ping, meeting responses, search and out of office. Autodiscover in its
POX, SOAP and JSON dialects, so clients configure themselves from an email
address and a password."). Built in the steps at the end; docs/progress.md
says which are done.

## What people get

- On an iPhone (Mail, Calendar, Contacts, Reminders, Notes), in Outlook
  for iOS and Android, and in Android's Exchange clients (Gmail, Samsung
  Email, Nine): add an Exchange account with the email address and the
  password (or an app password). The device finds the server by itself
  and gets mail, calendars, contacts, tasks and notes in one account, with
  push.
- Protocol versions 14.1 and 16.1 (MS-ASHTTP). A device picks the highest
  it knows; both are served by the same code, with the 16.x differences
  (calendar `Instance`/`ClientUid` handling, `Find`, drafts sync) noted
  where they apply.
- Mail lives in Hearth Mail. Calendars, contacts, tasks and notes live in
  the cloud (Hearth, or Nextcloud) and are reached through a bridge over
  CalDAV and CardDAV, so the same events and cards appear in the cloud's
  web pages and in any DAV client. With Hearth, the phone's one password
  (a Hearth app password of the Mail scope, made for a person with a
  native Hearth Mail mailbox) opens all of it. Hearth syncs no notes with
  phones.
- An iPhone or Mac can instead be set up in one tap: after signing in on
  Hearth Mail's setup page, a `.mobileconfig` profile installs the mail
  account (IMAP and SMTP) and CalDAV and CardDAV accounts for the cloud.

![An ActiveSync device from setup to push](img/activesync-flow.svg)

![Where each ActiveSync class is kept](img/activesync-parts.svg)

## How it is built

Two new crates, so the protocol can be tested without a server:

- `crates/activesync-proto`: no server code. The WBXML codec (MS-ASWBXML),
  its code pages generated from the specification's tables
  (`tools/activesync/codepages.py`, the source and its version named in
  the generated file), the request line (the plain and the base64 query of
  MS-ASHTTP 2.2.1.1.1), and the conversions between ActiveSync items and
  iCalendar and vCard (MS-ASCAL, MS-ASCNTC, MS-ASTASK, MS-ASNOTE) through
  the calcard crate, which comes back from the fork base (vendor/calcard,
  0.3.14, as inbuxa had it).
- `crates/activesync`: the server side. One HTTP route,
  `/Microsoft-Server-ActiveSync`, answered by the HTTP listener that
  already serves JMAP; sign-in is the listener's (Basic with the password
  or an app password, or a bearer token).

### Mail: the JMAP methods, in process

Every mail command is carried out by building a JMAP request and handing
it to the same `handle_jmap_request` the `/jmap` endpoint uses, with the
device's access token: `Mailbox/get` and `Mailbox/changes` for
FolderSync, `Email/query`, `Email/changes` and `Email/get` for Sync,
`Email/set` for flags, moves and deletes, `Email/import` and
`EmailSubmission/set` for sending, `VacationResponse` for out of office,
`Principal/query` for the address book search. Why: one implementation
of permissions, quotas, ACLs on shared mailboxes, undelete, legal holds
and push for every protocol, and nothing for ActiveSync to keep in step.
One ActiveSync command is one in-process JMAP request (several method
calls with back-references), so there is no extra round trip; the cost is
building and reading the JSON, measured in step 4.

Bodies go as the device asks ([MS-ASAIRS] `BodyPreference`). MIME is
the stored message byte for byte, but for an HTML part written without
a doctype that carries the `html, div {height:100%}` rule described
below: that part goes with the height commented out and a doctype in
front, in its own transfer encoding and charset, and its headers, the
other parts and the boundaries stay as stored. iPhone Mail lists a
folder as 500 bytes of plain text and fetches a whole message as MIME
(`MIMESupport` 2), rendering the HTML part itself, so this is the body
it shows. HTML is the sender's own document,
unchanged except its charset declaration, which says UTF-8 as the text
is sent in, and a `<!DOCTYPE html>` in front when it has none, so phones
lay it out in standards mode as web mail does (in quirks mode a quoted
newsletter's `div {height:100%}` made every block one window tall and
ran them over each other on iPhone Mail). Such a document, written
without a doctype, also goes with the `height:100%` of its `html, div`
rules commented out, in case a phone shows it inside a quirks-mode page
of its own; nothing else in the style sheets changes. A message whose HTML is in several parts (a disclaimer a
gateway added as its own part) goes as one document with the later
parts in its body. A device's `TruncationSize` cuts MIME only before a
part delimiter (whole parts, the HTML complete when it fits) and HTML
only where its markup is closed, never inside a tag, a comment or a
style sheet; `EstimatedDataSize` is the size of the whole body sent.

A message's `ConversationId` is 16 bytes, as Exchange's: the first half
of SHA-256 over `<account id>/<thread id>`. JMAP numbers threads per
account, so a thread id alone repeats across accounts, and iPhone Mail,
which groups conversations across all its accounts by this value, showed
unrelated mail of several accounts as one conversation while the thread
id itself was sent. The same message has the same id in Sync, Search and
ItemOperations. `ConversationIndex` is not sent: in ActiveSync it is the
first message's send time plus one 5-byte level per reply in the
message's ancestry ([MS-ASCON] 2.2.2.4), and a JMAP thread does not
record reply depth, so a value built from it would misplace replies.

A folder's first sync (and GetItemEstimate before it) lists the folder
with `Email/query`, filtered and sorted by receipt date. With PostgreSQL
or MySQL as the search store (as when it is the data store) the message
cache answers that, current the moment a message is stored. With another
search store (RocksDB, FoundationDB, SQLite, an external search engine) it
goes through the search index, which a background task fills shortly
after delivery: a message that arrives in that moment can be left out of
the device's first listing, and the device gets it only after a resync.
So the server does not start with ActiveSync on and such a search store:
it says why and exits. `HEARTH_MAIL_ACTIVESYNC=off` turns ActiveSync off (its
address is then not found and Autodiscover does not offer it), and the
server starts on those stores. The gap itself is not fixed.

### Calendars, contacts, tasks, notes: the DAV bridge

- Settings (environment). Without `HEARTH_MAIL_DAV_URL` the bridge is off and
  devices get mail only. With it, `HEARTH_MAIL_DAV_AUTH`,
  `HEARTH_MAIL_DAV_SCHEDULING` and `HEARTH_MAIL_DAV_MISSING_FOLDERS` are required:
  none has a default, and the server stops at its start, naming the
  setting, when one is missing or has another value than those below (a
  bridge that is quietly off, or on with a value nobody chose, is worse
  than a server that says what it needs).
  - `HEARTH_MAIL_DAV_URL`: the cloud's DAV root
    (`https://<cloud>/remote.php/dav` for Hearth and Nextcloud).
  - `HEARTH_MAIL_DAV_AUTH`, how Hearth Mail signs in there:
    - `passthrough`: with the credentials the device signed in with. For
      a cloud that accepts the same passwords: Hearth (the phone's
      password is a Hearth app password of the Mail scope, which Hearth
      Mail checks with Hearth and Hearth's DAV accepts), or a Nextcloud on
      the same directory. A device signed in with a token gets mail only.
    - `app-password`: with an app password the person links once on the
      setup page, through Nextcloud's Login Flow v2 (the person approves
      Hearth Mail in Nextcloud; Nextcloud hands over an app password that
      the person can revoke there at any time). Kept in the store, per
      account.
  - `HEARTH_MAIL_DAV_SCHEDULING`, who sends the mail a meeting needs
    ("Meetings" below): `server` or `client`.
  - `HEARTH_MAIL_DAV_MISSING_FOLDERS`, what happens when the cloud lists no
    calendar for tasks, or none for notes: `create` or `leave`
    ("Discovery" below).
  - `HEARTH_MAIL_DAV_PRIVATE_NETWORK` (`true` or `false`; unset is `false`).
    The cloud's address must be `https`. Plain `http` is taken only with
    `true`, which says the cloud is on a private network with the mail
    server (`http://hearth:8080/remote.php/dav` between two containers).
    Saying so is not trusted alone, since in `passthrough` the bridge
    sends people's own passwords: with `true` the bridge connects to
    private addresses only (loopback, 10/8, 172.16/12, 192.168/16,
    169.254/16, 100.64/10, fc00::/7, fe80::/10). A name that resolves to
    a public address is not connected to, an address written as a public
    IP stops the start, and redirects are not followed. The Apple
    profile then carries no CalDAV and CardDAV accounts: the address is
    one phones cannot use.
  - What each cloud takes. Hearth: `passthrough`, `server`, `leave`.
    Nextcloud: `app-password` (or `passthrough`), `server`, `create`.
- Discovery: `current-user-principal`, then `calendar-home-set` and
  `addressbook-home-set` (RFC 4791, 6352). Each calendar becomes a
  calendar folder when it holds VEVENT, a task folder when it holds VTODO
  (a Nextcloud calendar holding both is both), a notes folder when it
  holds VJOURNAL; each address book a contacts folder. Notes are VJOURNAL
  entries (RFC 5545). The first collection of each class, in the order
  the cloud lists them, is the device's default folder; the bridge never
  sorts them (a new Hearth account's are "Personal", the default for
  events and to-dos, a to-do list "Inbox" and "Contacts"). Read-only
  collections (the birthday
  calendar) are left out. When no calendar holds VTODO or VJOURNAL,
  `HEARTH_MAIL_DAV_MISSING_FOLDERS` decides: with `create` a "Tasks" or "Notes"
  calendar is made (MKCALENDAR) the first time a device asks for folders
  (Nextcloud 35's own calendars hold events only); with `leave` nothing is
  made and the device has no folder of that class. Hearth takes `leave`:
  it lists to-do lists itself, and it syncs no notes with phones, so the
  device has no notes folder (a journal calendar made in Hearth would be
  one, as on any CalDAV server).
- For any cloud the bridge handles two things notes can need: a PUT
  answered without an ETag (the bridge reads it with one PROPFIND, and
  the item does not come back down as a change), and a refused edit
  (412) without a change to the item (the device is told "conflict" and
  is sent the cloud's copy again).
- Changes: `sync-collection` (RFC 6578) with the token kept per device and
  folder; Nextcloud and Hearth both support it. Writes are `PUT` with
  `If-Match` (no lost updates), deletes are `DELETE` with `If-Match`. A
  device's change the cloud refuses (412) is answered "conflict" and the
  cloud's copy is sent to the device again. Changes that do not fit a
  window wait for the next one.
- Cost: a Sync of a folder is one change report and, when items come
  down, one multiget for the whole window: never a request an item, and
  no change report while a backlog from an earlier one is still going
  out (a first sync of 2,000 events in windows of 100 is 22 requests). The
  folder list is two requests to find the homes and one to list each. All
  devices share one connection pool to the cloud.
- Conversion: MS-ASCAL <-> VEVENT (recurrences, exceptions, attendees,
  reminders, time zones as the ActiveSync `TimeZone` blob), MS-ASCNTC <->
  vCard 3/4, MS-ASTASK <-> VTODO, MS-ASNOTE <-> VJOURNAL. What has no
  counterpart is kept: the original iCalendar or vCard is read before a
  change is written, and only the properties ActiveSync carries are
  replaced, so a field set in Nextcloud survives an edit on the phone.
- Meetings (`HEARTH_MAIL_DAV_SCHEDULING`). Exactly one side must send a
  meeting's mail, or the organizer gets two answers or none.
  - `server`: the cloud is the scheduling agent (RFC 6638). MeetingResponse
    writes the attendee's answer (PARTSTAT) into the calendar and the cloud
    sends the REPLY; a meeting made on a device is written with its
    attendees and the cloud sends the REQUESTs. The bridge sends nothing
    and never marks an event SCHEDULE-AGENT=CLIENT. For Hearth, and for
    Nextcloud too: Nextcloud schedules on every write whether or not
    anything else sends, so with `client` its organizers would get the
    answer twice. (A Nextcloud's answers to people outside it go out
    through the mail account set in Nextcloud's own settings.)
  - `client`: the cloud only stores (a plain CalDAV server). For a 16.x
    device that asks (`SendResponse`), Hearth Mail sends the REPLY itself,
    from the account, with a copy in Sent.
  - Not solved by either value: a 14.1 device mails its own answers and
    invitations (SendMail), as the specification has it. With `server`
    the organizer can then get the device's mail and the cloud's.
- An invitation from someone in the same cloud is already in the
  attendee's calendar when its mail arrives: the cloud files it itself,
  under a name of its own. MeetingResponse answers that copy, never a
  second one: Hearth's refusal of the duplicate names the copy (403
  `no-uid-conflict` with its address); Nextcloud's names nothing (400),
  and the copy is found by its UID with one calendar-query.
- The bridge speaks plain CalDAV and CardDAV; what differs between clouds
  is in the settings above, not in code paths chosen by the cloud's name.

### Device state

Per account, device and folder: the sync key, the folder's state at that
key (the JMAP state for mail, the DAV sync token for the rest), and which
items the device has (ActiveSync needs to know what to delete). Kept in
the in-memory key-value store under its own prefix (`KV_ACTIVESYNC`), not
in a new store layout: nothing changes for the data Hearth Mail reads, so the
rollback in docs/cutover.md stays as it is. Each entry expires after 60
days without use; a device whose state expired is told to sync again from
the start (status 3 or 9, as the specification provides). The previous
key's state is kept until the device uses the new one, so a device that
lost a response repeats the request and gets the same answer.

A mail folder's state records the item format its messages were sent in
(`MAIL_ITEM_FORMAT`, crates/activesync/src/commands/sync.rs). When a
change must replace what devices already hold (the format is raised;
1 is the unique `ConversationId`), a folder synced under an older format
is answered status 3 on its next Sync, and Ping names it so that Sync
comes at once. The device starts the folder again from key 0, which
saves today's format, and downloads its window anew: once per device and
folder. Calendars, contacts and the folder list are not touched.

### Push

Ping (MS-ASCMD 2.2.1.13) waits on the server's push manager for mail, the
same events JMAP's EventSource receives, so a delivery answers a waiting
Ping at once. Folders in the cloud have no push to Hearth Mail: while a
Ping waits, their sync tokens are compared every 60 seconds (one PROPFIND
per folder, a few hundred bytes). Heartbeats from 60 to 3540 seconds are
accepted (the specification's limits; Exchange allows up to 59 minutes).

### Commands

| Command | What it does here |
|---|---|
| OPTIONS | versions 14.1, 16.1 and the commands below |
| Provision | a policy with no device rules (no PIN, no encryption demanded); keys are issued but not enforced (no 449), and remote wipe is not offered |
| FolderSync, FolderCreate, FolderUpdate, FolderDelete | mailboxes; DAV calendars, address books and journals |
| Sync | the five classes; Add, Change, Delete, Fetch; windowing, filter types (time windows for mail and calendars, incomplete tasks), MIME and body preferences (AirSyncBase), conflicts resolved with the server winning |
| GetItemEstimate | counts from the same change logic |
| ItemOperations | Fetch of a message, a body or an attachment; EmptyFolderContents |
| MoveItems | `Email/set` mailboxIds |
| SendMail, SmartReply, SmartForward | `Email/import` into Sent and `EmailSubmission/set`; SmartReply and SmartForward add the original (quoted, or as attachments when the device sends no `ReplaceMime`) |
| MeetingResponse | from an invitation in the mail or an event in a calendar: the event is written to the calendar with the attendee's answer (PARTSTAT), or the cloud's own copy of it is answered; the iTIP REPLY (RFC 5546) to the organizer is the cloud's with `HEARTH_MAIL_DAV_SCHEDULING=server` and Hearth Mail's with `client`; the invitation's mail is moved to Deleted Items, as Exchange does |
| Search | Mailbox (JMAP text search in a folder or everywhere) and GAL (the people in the directory the account can see) |
| Settings | Oof (JMAP VacationResponse, with the message and the dates), DeviceInformation (kept with the device), UserInformation (the account's addresses) |
| Ping | above |
| ResolveRecipients | the GAL search, for addresses typed in a message |
| Find (16.1) | the Search command's mail part |
| ValidateCert | not offered: devices check certificates themselves |

### Autodiscover

Alongside the Thunderbird autoconfig that is there now:

- POX: `POST /autodiscover/autodiscover.xml` already answers the Outlook
  schema; the ActiveSync schema
  (`.../autodiscover/mobilesync/responseschema/2006`, MS-ASCMD 2.2.1.1)
  is added, answering with `https://<host>/Microsoft-Server-ActiveSync`.
- SOAP: `POST /autodiscover/autodiscover.svc`, `GetUserSettings` and
  `GetDomainSettings` (MS-OXWSADISC): the display name, the address, and
  the IMAP, POP3 and SMTP connection settings; settings Hearth Mail
  doesn't have (EWS, ECP, OAB) are answered with `SettingIsNotAvailable`.
  MS-OXWSADISC has no ActiveSync setting, so ActiveSync clients that use
  SOAP fall back to POX, as with Exchange.
- JSON: `/autodiscover/autodiscover.json/v1.0/<address>?Protocol=ActiveSync`
  (and `AutodiscoverV1`, as now), which Outlook mobile asks first.
- All three answer anonymously, from the address alone, under the
  anonymous rate limit when an administrator sets one (none ships). The ActiveSync answers and the SOAP settings are
  given only for domains this server serves (others get the dialect's
  error: mobilesync status 2, SOAP `InvalidUser`/`InvalidDomain`, JSON
  `MailboxNotFound`); the Outlook POX answer is unchanged. The SOAP
  connection settings follow the legacy-protocol policy, as POX does.

### The Apple profile

`/setup` (Hearth Mail's own small page, no console needed): the person
signs in with address and password; the page offers "Download for iPhone
and Mac" and, with `HEARTH_MAIL_DAV_AUTH=app-password`, "Connect Nextcloud".
The profile holds a `com.apple.mail.managed` payload (IMAP on 993, SMTP on
465, the address as user name) and, when `HEARTH_MAIL_DAV_URL` is a public
`https` address, `com.apple.caldav.account` and `com.apple.carddav.account`
payloads for it with the cloud user name (a cloud on a private network
has an address phones cannot use, so the profile then has mail only); no
password is put in it (the device asks once). It is served
as `application/x-apple-aspen-config` and is unsigned at first (iOS shows
it as "Unverified"); signing it with the server's certificate is a
follow-up.

## Tests

- Unit tests in both crates: WBXML round trips and the specification's
  own byte examples (MS-ASWBXML 3.1), the query forms (MS-ASHTTP 4.x),
  every converter both ways with the specification's examples (MS-ASCAL,
  MS-ASCNTC, MS-ASTASK, MS-ASNOTE section 4), sync-state bookkeeping.
- Replays: recorded sessions of iPhone Mail, Outlook mobile and an Android
  Exchange client (`tests/resources/activesync/<client>/`), each a list of
  requests (headers, query and the body as XML) and the answers expected.
  They are built from the specification's examples (MS-ASCMD section 4,
  MS-ASAIRS, MS-ASHTTP) and the documented behaviour of each client
  (headers, user agents, the order of commands at setup); each file names
  its source. They are not captures from real devices: none were
  available.
- Bodies: an Outlook reply chain
  (tests/resources/activesync/outlook-reply-chain.eml) fetched as MIME
  and as HTML, whole and cut (tests/src/activesync/bodies.rs); an
  Exchange Online reply with a signature table, a small-print footer,
  quoted messages and pictures by Content-ID
  (tests/resources/activesync/outlook-clinic-reply.eml) listed by Sync
  as a new iPhone lists the Inbox, as MIME, as HTML, with both named and
  with a small limit; a web-mail reply quoting a newsletter that sets
  `html, div {height:100% !important}`
  (tests/resources/activesync/owa-reply-quoted-notice.eml) sent as HTML
  with a doctype and as MIME with its HTML part repaired.
- Conversations (tests/src/activesync/conversations.rs): two new
  accounts whose first threads have equal ids get different 16-byte
  `ConversationId`s, the same in Sync and ItemOperations; a folder whose
  state is made older than the item format gets Ping's notice, status 3
  once, the message again from key 0 with the same id, then normal
  syncs.
- Integration: the replays run against a test server (the `tests` crate),
  and with the bridge on against a throwaway Hearth (hearth.txt) and a
  throwaway Nextcloud (nextcloud.txt), end to end: folders, items of each
  class both ways, Ping, invitations from outside and from the same cloud,
  who sends the answer. The Hearth one runs against a Hearth set up as a
  deployment beside Hearth Mail: the channel on, native mailboxes, Mail
  app passwords. Both sessions count the bridge's requests to the cloud step by step, and the
  Hearth one can time a first sync of a large account
  (`ACTIVESYNC_SPEED=<events>,<contacts>`).
- Unproven until the maintainer tries them: real iPhones, Outlook mobile and
  Android devices. docs/progress.md lists each as unproven until then.

## Running the tests

    ci/cargo.sh test -p activesync-proto -p activesync -p dav-client
    HM_PG=1 STORE=PostgreSql ci/cargo.sh test -p tests activesync -- --test-threads=1
    tools/activesync/test-dav-nextcloud.sh      # the DAV client, throwaway Nextcloud
    # the replays with the bridge on, against a throwaway Hearth built
    # from a Hearth checkout, and against a throwaway Nextcloud
    HEARTH_SRC=<checkout> STORE=PostgreSql tools/activesync/test-bridge-hearth.sh
    tools/activesync/test-bridge-nextcloud.sh server
    # the same two as ci scripts, for a test machine's runner
    HEARTH_SRC=<checkout> STORE=PostgreSql ci/bridge-test.sh hearth
    ci/bridge-test.sh nextcloud server

## Steps

1. This plan.
2. `activesync-proto`: WBXML, code pages, the request line.
3. Autodiscover: the ActiveSync POX schema, SOAP, the JSON protocol.
4. `activesync`: OPTIONS, Provision, FolderSync, Sync for mail,
   GetItemEstimate, ItemOperations, MoveItems, SendMail, SmartReply,
   SmartForward, Search, Settings, Ping.
5. The DAV bridge: discovery, the four classes, MeetingResponse.
6. `/setup` and the Apple profile; Login Flow v2.
7. Replays, the throwaway proof, the README.

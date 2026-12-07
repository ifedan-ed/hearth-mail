# Contract: hearth-mail-server and its front ends

Status: draft, 2026-09-18. Expands SPEC.md §5.2.

## Parties

| Party | What it is | How it reaches the server |
|---|---|---|
| **hearth-mail-server** | The mail server | — |
| **hearth-mail-webmail** | The Hearth Mail fork of ihasmail: a Node server and a web app. Public ihasmail stays Stalwart-facing and isn't party to this (SPEC.md §5) | Its **Node server** calls hearth-mail-server, server to server. The browser only ever talks to hearth-mail-webmail |
| **Hearth Mail Admin** (`hearth-mail-admin`) | A static web app, a fork of Stalwart WebUI | The **browser** calls hearth-mail-server directly, cross-origin |

That split decides most of what follows. Cross-origin rules matter only for
Hearth Mail Admin. Token custody matters most for hearth-mail-webmail, which holds
tokens on its server for people who aren't there.

## What upstream does today

Observed in the source at `v0.16.22` and against a running hearth-mail-server on
2026-09-18. It's shared AGPL code, not Enterprise.

- **OAuth endpoints:** discovery at `/.well-known/oauth-authorization-server`
  and `/.well-known/openid-configuration`; the sign-in page at `/login`, which
  posts to `/api/auth`; `/auth/token` (authorization code with PKCE, device
  code, refresh token); `/auth/device`, `/auth/introspect`, `/auth/userinfo`;
  dynamic client registration at `/auth/register`, which issues "stateless"
  sealed client ids that carry their own redirect URIs; `/api/discover/{user}`,
  which Hearth Mail Admin uses to find the endpoints.
- **There's no revocation endpoint.** Tokens are stateless and sealed, so a
  token can only be invalidated by changing the account's password.
  *27.1 adds one* (K-S4): `/auth/revoke` (RFC 7009), listed as
  `revocation_endpoint` in both discovery documents. A revoked access or
  refresh token is refused on every node until it would have expired. Each
  account keeps a list of revoked tokens in the in-memory store; the list is
  cached with the account and the cache entry is dropped cluster-wide on a
  revocation. A token issued to a client is revoked only by that client
  (with its secret, if it has one). A token that doesn't validate is
  answered `200`, as the RFC asks. Revoking a refresh token doesn't revoke
  the access tokens it minted, since nothing links them; a client revokes
  both.
- **Clients aren't required to be registered, by default.**
  `x:OidcProvider.requireClientRegistration` defaults to `false`. With it off,
  any `client_id` with any redirect URI is accepted (HTTP ones only with PKCE).
  With it on, a registered `x:OAuthClient` must use one of its `redirectUris`,
  and an unregistered id is refused unless the person signing in holds
  `oAuthClientOverride`.
- **Cross-origin:** `x:Http.usePermissiveCors` (all origins, `*`) defaults to
  off, and is forced on in recovery mode, which includes first-boot bootstrap.
  The OAuth metadata, token and OpenID endpoints answer `*` regardless. So on a
  configured server running normally, Hearth Mail Admin's JMAP calls from another
  origin are **blocked**, unless an operator allows every origin.
- **A server with no public URL** returns relative OAuth endpoints (`/login`)
  and an empty issuer. Hearth Mail Admin now resolves them against the server's
  address (fixed 2026-09-18).
- **Endpoint gating:** `x:Http.allowedEndpoints` is an expression that can
  refuse endpoints by path and client IP. JMAP administration shares `/jmap`
  with everything else, so it can't separate admin calls on its own.
- **ihasmail today** (public, and so the starting point for hearth-mail-webmail)
  signs in with HTTP Basic auth and keeps the password sealed in its session
  store (`sealedCredentials: {username, password}`), sending it on every
  upstream call. It registers JMAP push subscriptions to its own URL, and reads
  permissions and edition from `/api/account`.

## Requirements

Each has an ID, and tests name the IDs they check.

### Discovery and versions

- **C-1.** The JMAP session carries a capability `urn:hearth-mail:jmap` (the fork's
  own namespace, SPEC.md §2.4) with:
  - `version`: Hearth Mail's version (`2026.9.18`);
  - `base`: the Stalwart release it's built on (`0.16.22`), absent once the
    fork no longer tracks upstream;
  - `contract`: this contract's version, an integer, starting at `1`;
  - `webmailUrl` and `adminUrl`: where the front ends are, if configured.

  In `accountCapabilities`, the signed-in principal's own account carries
  `urn:hearth-mail:jmap` with `logo`: the logo that applies to it (multi-tenancy
  MT-22), a string (URL or data URL) or `null`. Added 2026-09-18.

  It also carries `legacyProtocols`: `enabled` or `disabled`, whether IMAP,
  POP3, ManageSieve and SMTP submission are off for the principal -- the
  stricter of the server's switch and its tenant's (legacy-protocols spec,
  Interfaces). A front end uses it to say why a mail app can't connect
  (LP-19). Added 2026-09-21.
- **C-2.** Each front end states the contract versions it supports and checks
  `contract` after signing in. Outside its range it stops, with a message
  naming both versions. For hearth-mail-webmail this replaces public ihasmail's
  "Stalwart 0.16 or later" check.
- **C-3.** A breaking change to anything in this document bumps `contract`.
  Adding optional fields doesn't.

### The front ends, configured once

- **C-4.** A server-level singleton, `x:FrontEnds`, in the fork's namespace,
  records `webmailUrl`, `adminUrl`, and `extraOrigins` (a list of further
  allowed origins). It's the single source for discovery (C-1), the OAuth
  client registrations (C-6), the cross-origin allowlist (C-14) and the admin
  lane (C-18). The installer sets it, and so does Hearth Mail Admin's setup wizard.

  **Built, 2026-10-11, as `hearth-mail:FrontEnds`.** A fork JMAP object under
  `urn:hearth-mail:jmap` rather than a registry object (open question 1), kept in
  the fork's subspace (`Fe`), like the other `Hearth Mail:` singletons; id
  `singleton`. Properties: `adminUrl`, `webmailUrl`, `webmailClientSecret`
  (write-only, at least 32 characters, stored only as its Argon2 hash;
  `webmailClientSecretSet` says whether one is), `extraOrigins`, and,
  server-set, `environmentAdminUrl`, `environmentWebmailUrl`,
  `environmentWebmailClientSecret`, `changedAt`, `changedBy`. `/get` needs
  `sysHttpGet`; `/set` needs `sysHttpUpdate` and `sysOAuthClientUpdate`;
  neither exists inside a tenant. A set registers the clients at once (C-6)
  and reloads the HTTP settings on every node (C-14); it's audited. The
  environment variables below keep working beside it and both are honored;
  where both give the webmail a secret the environment's wins, so setting
  one is refused while `HEARTH_MAIL_WEBMAIL_CLIENT_SECRET` is set. The installer's
  `hearth-mail join` sets it from a second machine. C-1 discovery and C-18's
  admin lane don't read it yet. Tests: `system::front_ends::front_ends_tests`.

### Sign-in

- **C-5.** Hearth Mail requires client registration: `requireClientRegistration`
  defaults to **true**, and `anonymousClientRegistration` to **false**, since
  anonymous dynamic registration would otherwise let anyone register a client
  with their own redirect URI and sidestep the requirement. Both are
  deliberate differences from upstream (see "Security note"). An operator who
  wants open dynamic registration for third-party apps can turn it back on;
  C-9's consent page still names every non-first-party client.

  **`oAuthClientOverride` only in bootstrap and recovery mode** (2026-09-29).
  Upstream lets an account holding it skip the client and redirect URI checks
  on the sign-in page, at the code exchange and in the device flow.
  Administrators hold it, so a link naming a made-up client and an attacker's
  redirect URI handed an administrator's code, and then a token, to the
  attacker: registration protected everyone except the accounts most worth
  phishing. Now the permission counts only in bootstrap and recovery mode,
  where the recovery administrator signs in before any client is registered.
  An administrator otherwise signs in like anyone else, through a registered
  client and one of its redirect URIs. Hearth Mail's production server was checked
  first: its front ends' clients are registered with the redirect URIs they
  use (C-6). Released in 2026.9.29.1. Checked by `tests/e2e/client_override.py` against the debug
  build, with the same script failing against the build before the change.
- **C-6.** Two first-party clients are registered as `x:OAuthClient` whenever
  `x:FrontEnds` is set or changed:
  - **`hearth-mail-admin`**: a public client (no secret), authorization code with
    PKCE S256, redirect URI `{adminUrl}/oauth/callback`.
  - **`ihasmail-hearth-mail`**: a confidential client with a secret held by the
    hearth-mail-webmail server, authorization code with PKCE S256, redirect URI
    `{webmailUrl}/api/auth/callback`.
  Hearth Mail Admin's `<meta name="oauth-client-id">` is set to `hearth-mail-admin`.
  Served by the server itself it uses the web interface's client,
  `hearth-mail-webui` (upstream's `stalwart-webui` until 2026-09-22, retired on
  start since).

  **Built (interim), 2026-09-18.** C-5's defaults are in the server, and
  `crates/common/src/manager/first_party.rs` registers the clients on every
  start, and again whenever `hearth-mail:FrontEnds` is set (C-4). Beside it,
  three environment variables give the same addresses: `HEARTH_MAIL_ADMIN_URL`, `HEARTH_MAIL_WEBMAIL_URL` and
  `HEARTH_MAIL_WEBMAIL_CLIENT_SECRET` (the webmail client is registered only when
  both of its variables are set). A web interface the server serves itself
  (none on a new install since SPEC.md §5.3; possible on one upgraded from
  Stalwart) is registered too, as its application's OAuth client id or `hearth-mail-webui`, at the
  server's public URL. A missing client is created. An existing one gains any
  redirect URI it lacks, and the webmail client gets the configured secret.
  Nothing an operator added is removed. Bootstrap and recovery mode skip this:
  their recovery admin holds `oAuthClientOverride`.

  Checked on a local first boot of the debug build: setup still signed in;
  after a restart with the three variables set, the server reported
  registration required and anonymous registration off, and held the three
  clients with the expected redirect URIs. A user signed in through each
  public client. A foreign redirect, an unregistered client and anonymous
  registration were refused, and so was the webmail client's code exchange
  with a wrong or missing secret. A second restart left three clients.

  An existing server that saved its OAuth settings keeps them (Hearth Mail's
  production server did). One upgraded from Stalwart that never saved them
  moves to the new defaults, with its web interface registered first.
- **C-7.** Third-party apps that want OAuth (Thunderbird, mobile apps) get a
  client in one of two ways: an administrator registers it (`x:OAuthClient`,
  in Hearth Mail Admin), or the operator turns anonymous dynamic registration back
  on (`/auth/register`, whose stateless client ids carry their own redirect
  URIs), accepting that anyone can then register. Either way, C-9's consent
  page names the app and its redirect host. Mail apps that sign in with a
  password or app password are unaffected, and that's everything Hearth Mail's
  users were observed doing (see "Security note").
- **C-8.** People sign in on **the server's own sign-in page** (`/login`,
  already HEARTH-MAIL-branded), never on a front end's form. Two-factor happens
  there, on the page's existing one-time-code step. Front ends never see a
  password. hearth-mail-webmail's own sign-in form is retired in favor of a
  redirect.
- **C-9.** **Consent for anything that isn't first-party.** When a client other
  than the two first-party ones asks to sign someone in, the sign-in page names
  the client and the host its redirect URI goes to ("*Thunderbird* wants access
  to your mail, and will return to *localhost*"). First-party clients skip it.
  **Decision**: this is what makes an authorization-code phishing link visible
  even where registration isn't required.

### Tokens

- **C-10.** hearth-mail-webmail holds tokens, never passwords. It keeps the access
  and refresh token for each session sealed in its session store, where it now
  keeps sealed credentials, and refreshes the access token before it expires.
  The browser still holds only hearth-mail-webmail's own session cookie. Public
  ihasmail's "the browser never holds a credential" property is kept.
- **C-11.** Hearth Mail Admin holds its tokens in the browser, as upstream WebUI
  does, since it has no server of its own. So admin tokens are short-lived
  (C-13).
- **C-12.** **Revocation**, which upstream can't do per token. Each refresh
  token belongs to a *grant*: one sign-in by one client on one device, with its
  own id. The server keeps a list of revoked grant ids until their tokens would
  have expired anyway, and checks it on every token use and refresh. Revoking
  is available:
  - per grant, through `POST /auth/revoke` (RFC 7009, for a token the client
    holds);
  - for the signed-in account: every grant, or every grant except this one
    ("sign out other sessions");
  - for an administrator: any account's grants;
  - automatically, on password change (as upstream does today) and on account
    deletion or suspension.
  A revoked token stops working on its next use, and never later than one
  access-token lifetime.
- **C-13.** Grants are listed per account (client, device description, created,
  last used, IP), so hearth-mail-webmail's "your sessions" screen shows server-side
  truth. Lifetimes, all configurable: access tokens 1 hour and refresh 30 days
  for hearth-mail-webmail; access tokens 15 minutes and refresh 8 hours for
  `hearth-mail-admin`.

### Cross-origin

- **C-14.** Cross-origin requests are allowed only from the origins in
  `x:FrontEnds`: `adminUrl`'s origin, `webmailUrl`'s origin, and
  `extraOrigins`. The server echoes the matching origin in
  `Access-Control-Allow-Origin` with `Vary: Origin`, never `*`, and sends
  nothing for any other origin.

  **Built (interim), 2026-09-18.** The allowed origins come from
  `HEARTH_MAIL_ADMIN_URL`, `HEARTH_MAIL_WEBMAIL_URL` and `HEARTH_MAIL_CORS_EXTRA_ORIGINS`
  (comma-separated), and since 2026-10-11 also from `hearth-mail:FrontEnds`'s
  `adminUrl`, `webmailUrl` and `extraOrigins` (C-4). Each is reduced to its origin,
  lowercased and without a default port, and anything that isn't an `http` or
  `https` URL is skipped. Every response carries `Vary: Origin`. A matching
  origin gets `Access-Control-Allow-Origin` echoed with the allowed headers and
  methods, and any other origin gets none. Responses that set their own CORS
  headers keep them (C-15). With `usePermissiveCors` on, or in bootstrap or
  recovery mode, upstream's `*` applies instead (C-16). Checked on a local
  build: in bootstrap mode every origin got `*`; after setup, the admin,
  webmail and extra origins were echoed on `/jmap/session` and on preflights
  for `/jmap/`, `/auth/token` and `/api/account`, a foreign origin and a
  request with no origin got none, and the OAuth discovery document stayed
  `*`.
- **C-15.** OAuth discovery metadata may stay `*`, since it's public and
  read-only. The token, revocation, introspection and userinfo endpoints follow
  C-14, so a random web page can't exchange or probe tokens.
- **C-16.** Bootstrap and recovery mode keep upstream's permissive CORS, since
  no front ends are configured yet and the admin needs to reach the server.
  They're also when the recovery administrator applies (SPEC.md §6.2).
- **C-17.** `x:Http.usePermissiveCors` stays available for operators, but
  turning it on logs a warning at startup saying which endpoints it opens.

### The admin lane

- **C-18.** Server-level administration (registry objects outside a tenant,
  `x:Bootstrap`, `x:Action`, `x:Task`, the telemetry and troubleshooting
  endpoints) requires a token issued to `hearth-mail-admin`. That's the new OAuth
  scope `hearth-mail:admin`, which only that client is ever granted. An admin
  account signing in through a mail client can't administer the server with
  that token, even though the account could.
- **C-19.** hearth-mail-webmail's own administration (accounts, domains, groups,
  lists, roles, tenants, the dashboard) uses the scope `hearth-mail:account-admin`,
  granted only to `ihasmail-hearth-mail`, and limited to those object types, plus
  `x:Metric` get and query for the dashboard's message cards (monitoring
  spec).
- **C-20.** Optionally, `x:FrontEnds.adminNetworks` (a list of CIDRs) limits
  where `hearth-mail:admin` requests may come from. Empty means anywhere.
- **C-21.** Basic auth never reaches the admin lane outside recovery mode. An
  administrator who needs a script uses an API key or an app password with an
  explicit admin scope, which is a separate, auditable credential.

### Push

- **C-22.** Unchanged from public ihasmail: hearth-mail-webmail registers JMAP push
  subscriptions to its own URL, with VAPID for browser notifications. The only
  difference is that it authenticates with its token rather than the password.

### Passwords over HTTP

- **C-23.** **Outside DAV, HTTP sign-in is a token, never a password.** JMAP
  (`/jmap`, with session, upload, download, event source and WebSocket), the
  management API (`/api`), and the OAuth endpoints that authenticate a user
  (`/auth/introspect`, `/auth/userinfo`, authenticated `/auth/register`)
  refuse an `Authorization: Basic` header with a 401 whose only challenge is
  `Bearer`, and don't check the password. CalDAV and CardDAV (`/dav`) keep
  Basic, since that's how calendar and contacts apps sign in, and their 401s
  still offer it. The sign-in page's own endpoint (`/api/auth`) takes the
  password in its body, not a header, and isn't affected. Neither is the token
  endpoint's client authentication. SCIM already takes an API key only.
  Bootstrap and recovery mode accept Basic everywhere, as they keep
  permissive CORS (C-16).
  **Decision**: without this, anyone can put up a copy of a front end on a
  server of their own that collects a person's password and replays it as
  Basic. Cross-origin rules (C-14) don't stop that, because a server isn't a
  browser, and neither does client registration (C-5), because Basic never
  goes through OAuth. With C-23, the password only goes to the server's own
  sign-in page (C-8), or to a DAV client or mail app the person set up
  themselves.
  An operator who needs Basic on every endpoint sets
  `HEARTH_MAIL_HTTP_BASIC_AUTH=all`; `dav`, the default, is this rule. Any other
  value logs a warning and keeps the default. The setting moves to the
  registry with `x:FrontEnds` (C-4).
  hearth-mail-webmail confirms a typed password, which it does before creating
  an app password, on `/api/auth` as its own client, to its registered
  redirect URI, with a PKCE challenge whose verifier it discards. A
  "two-factor code needed" answer counts as confirmed, since the server gives
  it only after the password matched.
  **Built, 2026-09-29.** `crates/http/src/auth/token_only.rs` names the
  paths; `request.rs` refuses before routing and picks the 401's challenge by
  path; `Http.basic_auth_everywhere` holds the setting. Test builds
  (`test_mode`) accept Basic everywhere, since the integration suites sign in
  with passwords. Checked by `tests/e2e/http_basic_auth.py` against the debug
  build, 26 checks: everything above, both front ends' sign-in path, a wrong
  password answered exactly as the right one, and a redirect URI the webmail
  didn't register refused.

### Security headers

- **C-24.** **The server's pages can't be framed.** Every `text/html` answer
  (the sign-in and device pages, the RSVP page, the console and account pages
  the server serves) carries `X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'` and
  `Referrer-Policy: strict-origin-when-cross-origin`. Every answer carries
  `X-Content-Type-Options: nosniff`, and every answer on a TLS listener
  `Strict-Transport-Security: max-age=15552000` (no `includeSubDomains`, no
  `preload`). A plain listener behind a proxy sends no HSTS; that's the
  proxy's to send. Each header is added only when the answer doesn't carry it
  already, so a page's own policy and the operator's `http.response_headers`
  win. A page already under a `frame-ancestors` rule gets no second one, which
  is how an operator who must frame the pages allows it.
  **Decision**: nothing in the suite frames these pages. The console and the
  webmail sign in by a top-level redirect, and the webmail's PDF preview
  frames its own origin's copy, not the server's.
  **Built, 2026-11-17.** `crates/http/src/security_headers.rs`, called from
  `request.rs` after the operator's headers. Checked in the system suite's
  OIDC test.
  The anonymous discovery documents that echo the address they're asked
  about (the three autoconfig paths, `autodiscover.xml`, `autodiscover.json`
  and `user-agent-configuration.json`) also carry
  `Content-Security-Policy: default-src 'none'; sandbox`, so a browser that
  opens one runs nothing on the server's origin.
  Observed before the change, in Hearth Mail's production logs from 2026-09-20 to 2026-09-29:
  every HTTPS password sign-in was the operator's own, apart from
  hearth-mail-webmail's password sign-in on 2026-09-22, before it moved to OAuth.
  The logs don't say whether a sign-in used a Basic header or the sign-in
  page.

## First boot

1. The installer, or Hearth Mail Admin's setup wizard, completes bootstrap
   (SPEC.md §6.2). In bootstrap mode, CORS is permissive (C-16) and the
   recovery administrator applies.
2. It sets `x:FrontEnds` (webmail and admin URLs, the public URL), which
   registers both first-party clients (C-6). For hearth-mail-webmail it returns the
   client secret once, for the installer to write into hearth-mail-webmail's
   environment.
3. After the restart out of bootstrap, CORS follows C-14, registration is
   required (C-5), and the recovery administrator is ignored (SPEC.md §6.2).

## Security note: upstream accepts any client by default

With `requireClientRegistration` off, which is upstream's default, the server
issues authorization codes to any `client_id` and any redirect URI, provided
PKCE is used for HTTP redirects. That allows authorization-code phishing:

1. An attacker sends someone a link to the **genuine** sign-in page, with the
   attacker's site as the redirect URI and a PKCE challenge the attacker made.
2. The person signs in on the real page, correctly, since nothing about it is
   fake.
3. The code goes to the attacker's site, and the attacker, holding the PKCE
   verifier, exchanges it for a working token to the person's mailbox.

Hearth Mail closes this with C-5 (registration required), C-9 (consent naming the
redirect host), C-15 (token endpoint not callable from arbitrary pages) and
C-18 (no admin scope for anything but `hearth-mail-admin`).

**Checked on Hearth Mail's production server (upstream Stalwart Enterprise
0.16.22), 2026-09-18, read-only:**

- `requireClientRegistration: false` and `anonymousClientRegistration: true`.
  So the gap is open, and turning registration on **alone wouldn't close it**:
  anyone can dynamically register a client with their own redirect URI without
  signing in, then run the same phishing flow with a "registered" client. C-5
  therefore also needs anonymous registration **off** by default, and C-9's
  consent page covers dynamically registered clients too.
- No `x:OAuthClient` is registered, and no dynamic registrations appear in the
  server log for September 6–18.
- The same log shows no sign of OAuth sign-ins by mail clients (no
  `OAUTHBEARER` or `XOAUTH2`). Sign-ins over those 12 days: IMAP 606, HTTPS
  208, submission 102. Of the HTTPS ones, 102 came from ihasmail's host (Basic
  auth), 26 were test probes, and 80 were two accounts' own devices. The log
  doesn't record the sign-in method, so this is strong circumstantial evidence,
  not proof.
- The one client that very likely depends on the open setting is Stalwart's
  own web interface (`/admin`, `/account`), which signs in as the unregistered
  client `stalwart-webui`.

**Fixed on production, 2026-09-18,** in the order that keeps the web
interface working throughout:

1. Registered `stalwart-webui` as an `x:OAuthClient` with exactly two redirect
   URIs, the `/admin` and `/account` OAuth callbacks.
2. Turned `anonymousClientRegistration` off and `requireClientRegistration` on,
   then reloaded settings.

Verified over the API with a test account: `stalwart-webui` signs in to both
callbacks and exchanges its code for a token; the same client with a foreign
redirect URI, an unregistered `client_id`, and anonymous dynamic registration
are all refused (401). Signing in to `/admin` and `/account` in a browser
was confirmed working the same day. To roll back, set the two settings back, destroy the
client and reload settings. This is the state C-5 and C-6 make the default.

## Acceptance tests

1. The session shows `urn:hearth-mail:jmap` with `version`, `base`, `contract: 1`
   and the front-end URLs (C-1).
2. A front end supporting only contract 2 refuses a contract-1 server with
   both numbers in its message (C-2).
3. Setting `x:FrontEnds` registers both clients with the right redirect URIs.
   Changing `adminUrl` updates `hearth-mail-admin`'s (C-4, C-6).
4. An unregistered `client_id` is refused at sign-in. A registered one with a
   foreign redirect URI is refused (C-5).
5. The phishing flow in the security note fails at step 1, and a registered
   third-party client with a non-first-party redirect shows the consent page
   (C-9).
6. hearth-mail-webmail signs in without ever handling a password. Its session
   store holds tokens only (C-8, C-10).
7. Revoking one grant stops that session within one access-token lifetime,
   leaves others working, and "sign out other sessions" keeps the current one
   (C-12).
8. A password change revokes every grant (C-12).
9. A cross-origin request from the admin origin gets that origin echoed. From
   any other origin it gets no CORS headers, on `/jmap` and on `/auth/token`
   alike (C-14, C-15).
10. In bootstrap mode, Hearth Mail Admin reaches the server from any origin (C-16).
11. An admin account's token from a third-party mail client can't read
    `x:NetworkListener`. The same account through `hearth-mail-admin` can (C-18).
12. hearth-mail-webmail's token can manage accounts and tenants but not listeners
    or certificates (C-19).
13. With `adminNetworks` set, an `hearth-mail:admin` request from outside is refused
    (C-20).
14. Basic auth to an admin method is refused on a configured server (C-21).

## Open questions

1. ~~Whether `x:FrontEnds` is a new registry object (a schema addition in the
   fork's namespace) or kept in the fork's own store.~~ Settled 2026-10-11:
   the fork's own store, as `hearth-mail:FrontEnds` (C-4), like the other `Hearth Mail:`
   singletons, which keeps upstream's generated schema untouched. Hearth Mail Admin
   needs a page for it, as it has for the sharing policy.
2. The consent page's wording and whether it remembers a decision per client.
3. API keys and app passwords with explicit scopes (C-21): what upstream's
   `x:ApiKey` already supports, to observe before specifying.
4. Whether hearth-mail-webmail's secret should rotate, and how.

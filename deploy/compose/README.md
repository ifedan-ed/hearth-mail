# Hearth Mail with Docker Compose

Three services: the mail server, PostgreSQL for its store and Unbound as
its DNS resolver. Nothing else is needed: this is a
whole mail server on its own. A server that belongs to a Hearth
installation adds one file and two settings ("The admin console's
sign-in", below).

## Start

Build the image in a checkout of this repository (`ci/build-image.sh`
prints its name, `hearth-mail:<commit>`), then, in this folder:

    cp .env.example .env              # then fill it in
    mkdir -p secrets etc data
    chmod 700 secrets
    head -c 24 /dev/urandom | base64 | tr -d '/+=' > secrets/pg-password
    chown 2000:2000 etc data          # the server runs as user 2000
    docker compose up -d
    docker compose logs server        # the one-time setup password

The first start opens a setup page on port 8080 (127.0.0.1 only; reach it
through your reverse proxy or an SSH tunnel). Sign in as `admin` with the
password from the log, choose PostgreSQL with host `postgres`, database and
user `hearth_mail` and the password in `secrets/pg-password`, and set up the
first domain and administrator. The server restarts on its own.

Point a reverse proxy at port 8080 for `HEARTH_MAIL_PUBLIC_URL`. The mail
ports (25, 465, 587, 143, 993, 995, 4190) are published directly. Then add
domains and mailboxes, from Hearth's Administration or over the management
API, and publish each domain's DNS records as the server lists them.

## The admin console's sign-in

No admin console ships with Hearth Mail since 2026-12-06: upstream's
console speaks upstream's wire names, which this server no longer answers.
A server of a Hearth installation is administered from Hearth's
Administration; a server on its own through the management API (JMAP, with
an administrator's API key). The sign-in settings below still decide who
may sign a console's client in, for a console built for these names.

`HEARTH_MAIL_CONSOLE_SIGNIN` in `.env` chooses who signs administrators
in to the console; the server does not start without it.

- `own`: the server's own sign-in page, with the administrator's password
  or passkey. This is the setting for a server on its own, and what
  `.env.example` has.
- `hearth`: Hearth's administrators open the console from Hearth's
  Administration with no second sign-in, and the console's own password
  sign-in is refused. Set `HEARTH_MAIL_ADMIN_URL` (the console's address)
  and `HEARTH_MAIL_HEARTH_URL` (Hearth's), put Hearth's public key in
  `secrets/hearth-console.pub`, and start with both files:

      docker compose -f docker-compose.yml -f docker-compose.hearth.yml up -d

  The console's pages must then be reachable only through the reverse
  proxy's site that asks Hearth first; Hearth's README ("Hearth Mail's
  admin console") has that site, the key pair and Hearth's settings.

The two are never open together: `own` with Hearth's file, or `hearth`
without it, stops the server at its start with the reason in
`docker compose logs server`. To go back to the password page (Hearth is
away, say), set `own`, start without the second file, and sign in with
the administrator's password.

## Calendars and contacts on phones, from Hearth

A phone set up with an Exchange account gets mail from this server and
calendars, contacts, tasks and notes from Hearth, through the server's DAV
bridge. `docker-compose.dav.yml` turns it on for a Hearth on the same
Docker host:

    docker compose -f docker-compose.yml -f docker-compose.dav.yml up -d

Set `HEARTH_MAIL_DAV_URL` (`http://hearth:8080/remote.php/dav`: Hearth's
service name and port on its network) and `HEARTH_MAIL_HEARTH_NETWORK`
(that network's name, from `docker network ls`) in `.env`. The file sets
the rest: the phone's own password signs in to Hearth, Hearth sends
meeting invitations and answers, no calendar is made in Hearth, and the
server connects to Hearth at private addresses only. A setting missing or
misspelt stops the server at its start with the reason. The file's head
says what to change for a cloud reached over the internet, or Nextcloud.

A domain whose mail passwords Hearth checks (`hearthAuthOnly`) needs this
file with its settings as they are: without it the switch can't be
turned on, and a server started without it while a domain has the switch
on stops and names what is missing.

## Why Unbound

A mail server needs a DNS resolver that does three things the usual ones
don't:

- Validates DNSSEC. DANE (TLSA records, used to check other servers'
  certificates) is only safe on validated answers; without a validating
  resolver the server logs "cannot validate DNSSEC" and turns DANE off.
  Docker's own resolver (127.0.0.11) and many hosting resolvers don't
  validate.
- Answers DNS blocklists. Spamhaus and the other lists refuse queries
  from big public resolvers (Google, Cloudflare, Quad9), so a server using
  them gets no blocklist answers or wrong ones.
- Passes long answers. Docker's resolver answers SERVFAIL when a reply is
  too long for UDP (TXT and TLSA records often are). Hearth Mail retries
  those over TCP, but a resolver of its own avoids the problem.

Unbound here resolves from the root itself, validates, and keeps the root
key up to date (RFC 5011, in the `unbound` volume). Only the server uses
it: it listens on its own network (`dns`, 172.30.53.0/24 by default) and
on no host port. The server's `dns:` entry sends every lookup to it.

Check it:

    docker compose exec unbound drill -D @127.0.0.1 nlnetlabs.nl   # flags include "ad"
    docker compose exec unbound drill @127.0.0.1 dnssec-failed.org # SERVFAIL: broken signature refused
    docker compose logs server | grep -i dnssec                    # nothing: DANE is on

The console's delivery test (Troubleshoot, any domain with TLSA records,
for example posteo.de) shows "DANE verified".

If 172.30.53.0/24 is taken on the host, set `HEARTH_MAIL_DNS_SUBNET` and
`HEARTH_MAIL_DNS_IP` in `.env`.

## The channel to Hearth (optional)

A server that belongs to a Hearth installation asks Hearth a few things
over a private channel; the first is whether a sender is in the
recipient's contacts, so that their mail skips the spam folder. A server
on its own leaves this out.

- Make a key of at least 32 characters and put the same one in
  `secrets/hearth-key` here and in the file Hearth's
  `MAIL_SERVICE_KEY_FILE` names:

      head -c 36 /dev/urandom | base64 | tr -d '/+=' > secrets/hearth-key

- In `docker-compose.yml` uncomment `HEARTH_MAIL_HEARTH_URL`,
  `HEARTH_MAIL_HEARTH_KEY_FILE` and the key's volume line. The URL is Hearth's
  internal listener (its `INTERNAL_LISTEN`, for example
  `http://hearth:8081`) on a Docker network the two share. It is never
  published through the reverse proxy.
- Both settings or neither: with one alone the server stops as it starts
  and says why in `docker compose logs server`. The settings this
  replaced (`HEARTH_MAIL_CONTACTS_LOOKUP_URL` and its secret) stop it the same
  way.

## Tested

`tools/hearth/smoke.py` runs against this example, started as above and
set up through the same API the setup page uses: mail between mailboxes
of two domains over SMTP and submission, IMAP, POP3, JMAP, Sieve, the
console's own sign-in (`own`) and the admin checks, and with
`HM_PROOF_DNS=1` the DNSSEC and DANE checks through Unbound. It needs the
ports in its first lines (set them in `.env`) and:

    HM_PROOF_DIR=$PWD HM_PROOF_SERVER=hearth-mail-server-1 HM_PROOF_PG_HOST=postgres \
      HM_PROOF_PG_SECRET=$PWD/secrets/pg-password python3 ../../tools/hearth/smoke.py

For a throwaway only: it makes test domains and mailboxes and leaves its
test administrator's sign-in in `./admin`.

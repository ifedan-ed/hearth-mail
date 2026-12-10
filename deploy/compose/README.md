# Hearth Mail with Docker Compose

Three services: the mail server, PostgreSQL for its store and Unbound as
its DNS resolver, beside a Hearth on the same Docker host. Hearth signs
every mailbox in, over the channel between the two (below).

## Start

Build the image in a checkout of this repository (`ci/build-image.sh`
prints its name, `hearth-mail:<commit>`), then, in this folder:

    cp .env.example .env              # then fill it in
    mkdir -p secrets etc data
    chmod 700 secrets
    head -c 24 /dev/urandom | base64 | tr -d '/+=' > secrets/pg-password
    head -c 36 /dev/urandom | base64 | tr -d '/+=' > secrets/hearth-key
    chown 2000:2000 etc data          # the server runs as user 2000
    docker compose up -d
    docker compose logs server        # the one-time setup password

The first start has no store and serves only the setup, on port 8080
(127.0.0.1 only; reach it through your reverse proxy or an SSH tunnel):
`x:Bootstrap/set` over JMAP, signed in as `admin` with the password from
the log. Choose PostgreSQL with host `postgres`, database and user
`hearth_mail` and the password in `secrets/pg-password`, and the first
domain. The answer holds the administrator's API key: give it to Hearth
as its provisioning key (Hearth's `MAIL_PROVISION_TOKEN_FILE`). The
server restarts on its own.

Point a reverse proxy at port 8080 for `HEARTH_MAIL_PUBLIC_URL`. The mail
ports (25, 465, 587, 143, 993, 995, 4190) are published directly. Then add
domains and mailboxes from Hearth's Administration, and publish each
domain's DNS records as the server lists them.

## The channel to Hearth

Every mailbox signs in with a Hearth app password, which the server asks
Hearth about over a private channel; the spam filter asks there too
whether a sender is in the recipient's contacts.

- `secrets/hearth-key` (made above, at least 32 characters) holds the key
  both sides share: put the same one in the file Hearth's
  `MAIL_SERVICE_KEY_FILE` names.
- `HEARTH_MAIL_HEARTH_URL` in `.env` is Hearth's internal listener (its
  `INTERNAL_LISTEN`, for example `http://hearth:8081`) on the Docker
  network the two share, `HEARTH_MAIL_HEARTH_NETWORK` that network's name.
  It is never published through the reverse proxy.
- A short or unreadable key, or a URL with a path, stops the server as it
  starts and says why in `docker compose logs server`. Without the
  channel the server receives and delivers mail but signs no mailbox in.

## Calendars and contacts on phones, from Hearth

A phone set up with an Exchange account gets mail from this server and
calendars, contacts and tasks from Hearth, through the server's DAV
bridge. `docker-compose.dav.yml` turns it on:

    docker compose -f docker-compose.yml -f docker-compose.dav.yml up -d

Set `HEARTH_MAIL_DAV_URL` (`http://hearth:8080/remote.php/dav`: Hearth's
service name and port on the shared network) in `.env`. The phone's own
password signs in to Hearth, Hearth sends meeting invitations and
answers, nothing is made in Hearth, and the server connects to Hearth at
private addresses only.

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

If 172.30.53.0/24 is taken on the host, set `HEARTH_MAIL_DNS_SUBNET` and
`HEARTH_MAIL_DNS_IP` in `.env`.

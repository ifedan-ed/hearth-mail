# Hearth Mail with Docker Compose

Three services: the mail server, PostgreSQL for its store and Unbound as
its DNS resolver, beside a Hearth on the same Docker host. Hearth signs
every mailbox in, over the channel between the two (below).

## Before you start

- A Hearth from its [quick start](https://docs.hearthsuite.cloud/admin/quick-start.html)
  on the same machine, with its proxy, and `jq` (`apt install jq`).
- 4 GB of memory for the three services, beside Hearth's.
- Port 25 open in both directions at your host (many keep outgoing 25
  closed until you ask), and the machine's reverse DNS set to the mail
  host name.
- Five names pointing at the machine: `mail`, `autoconfig`,
  `autodiscover`, `mta-sts` and `ua-auto-config`, each under the mail
  domain (`mail.example.org` and so on). All five go into the server's
  certificate, and it gets none while one of them is missing.
- An x86-64 machine: the published image,
  `ghcr.io/ifedan-ed/hearth-mail`, is for that kind only. To build it
  yourself, run `ci/build-image.sh` on a machine with Docker, 16 GB of
  memory and 20 GB of disk; it ends with `built hearth-mail:<commit>`.
- This repository, for the folder with the settings:

      git clone https://github.com/ifedan-ed/hearth-mail.git
      cd hearth-mail

## Start

1. Make the private channel on Hearth's side first, as Hearth's manual
   describes ([Hearth Mail](https://docs.hearthsuite.cloud/admin/mail-server.html#making-the-private-channel)):
   its network `hearth_mail-channel` and the key file
   `mail-service-key`.

2. Copy this folder to its own place and fill in `.env`: the image
   (the newest [release](https://github.com/ifedan-ed/hearth-mail/releases)),
   the mail host name and its https address. The channel's lines
   are right as they stand for a Hearth from its quick start.

       sudo mkdir /srv/hearth-mail && sudo chown "$(id -u):$(id -g)" /srv/hearth-mail
       cp -r deploy/compose/. /srv/hearth-mail
       cd /srv/hearth-mail
       cp .env.example .env
       mkdir -p secrets etc data
       chmod 700 secrets
       head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > secrets/pg-password
       sudo cp /srv/hearth/secrets/mail-service-key secrets/hearth-key
       sudo chown -R 2000:2000 etc data secrets/hearth-key   # the server runs as user 2000
       sudo chmod 700 etc
       docker compose up -d --wait
       docker compose logs server    # the one-time setup password

3. The first start has no store and serves only the setup. Put your host
   name, your mail domain and the password from the log into the first
   three lines, and run:

       HOST=mail.example.org
       DOMAIN=example.org
       PASSWORD=<the setup password>
       jq -n --arg host "$HOST" --arg domain "$DOMAIN" --rawfile pg secrets/pg-password '{
         using: ["urn:ietf:params:jmap:core", "urn:hearth-mail:jmap"],
         methodCalls: [["x:Bootstrap/set", {update: {singleton: {
           serverHostname: $host, defaultDomain: $domain,
           requestTlsCertificate: true, generateDkimKeys: true,
           dataStore: {"@type": "PostgreSql", host: "postgres", port: 5432,
             database: "hearth_mail", authUsername: "hearth_mail",
             authSecret: {"@type": "Value", secret: $pg}},
           tracer: {"@type": "Stdout", level: "info", ansi: false}
         }}}, "0"]]}' |
         curl -sS -u "admin:$PASSWORD" -H 'Content-Type: application/json' \
           --data @- http://127.0.0.1:8180/jmap/ |
         (umask 077 && jq -er '.methodResponses[0][1].updated.singleton.secret' > secrets/admin-api-key) &&
         echo "set up"

   The answer is the administrator's API key, now in
   `secrets/admin-api-key`. It is shown only this once.

4. Point the proxy at port 8180. With Caddy, add these sites (Hearth's
   manual has the rest of its file). The `http` ones let the server prove
   its names on port 80 for its own certificate, which the mail ports
   use; Caddy keeps the one for https.

       http://mail.example.org, http://autoconfig.example.org, http://autodiscover.example.org, http://mta-sts.example.org, http://ua-auto-config.example.org {
       	handle /.well-known/acme-challenge/* {
       		reverse_proxy 127.0.0.1:8180
       	}
       	handle {
       		redir https://{host}{uri} 303
       	}
       }

       mail.example.org, autoconfig.example.org, autodiscover.example.org, mta-sts.example.org, ua-auto-config.example.org {
       	reverse_proxy 127.0.0.1:8180
       }

5. Start the server on its store. Then tell it to prove its names over
   port 80, since the proxy has port 443, let Hearth's own network in
   whatever happens, and start it again:

       docker compose restart server
       sleep 15
       api() {
         curl -sS -H "Authorization: Bearer $(cat secrets/admin-api-key)" -H 'Content-Type: application/json' \
           --data "{\"using\":[\"urn:ietf:params:jmap:core\",\"urn:hearth-mail:jmap\"],\"methodCalls\":[[$1,\"0\"]]}" \
           http://127.0.0.1:8180/jmap/ | jq -c '.methodResponses[0][1]'
       }
       ACME=$(api '"x:AcmeProvider/get",{"ids":null}' | jq -r '.list[0].id')
       api "\"x:AcmeProvider/set\",{\"update\":{\"$ACME\":{\"challengeType\":\"Http01\"}}}"
       api '"x:AllowedIp/set",{"create":{"h":{"address":"172.31.184.0/24","reason":"Hearth"}}}'
       docker compose restart server

   Within a minute or two the mail ports have their certificate; this
   shows who issued it:

       echo | openssl s_client -connect mail.example.org:993 2>/dev/null | grep issuer

   When it still says `rcgen self signed cert`, `docker compose logs
   server | grep acme` has the reason. After a failed try the server
   waits about ten minutes and tries again by itself.

6. Give Hearth the API key, as its provisioning key
   ([Joining the two](https://docs.hearthsuite.cloud/admin/mail-server.html#joining-the-two)).
   From then on domains and mailboxes are made in Hearth's
   Administration > Mailboxes, which also lists the DNS records each
   domain needs (MX, SPF, DKIM, DMARC and the rest): publish them.

The mail ports (25, 465, 587, 143, 993, 995, 4190) are published
directly.

## The channel to Hearth

Every mailbox signs in with a Hearth app password, which the server asks
Hearth about over a private channel; the spam filter asks there too
whether a sender is in the recipient's contacts.

- `secrets/hearth-key` holds the key both sides share: the same as in the
  file Hearth's `MAIL_SERVICE_KEY_FILE` names, at least 32 characters.
- `HEARTH_MAIL_HEARTH_URL` in `.env` is Hearth's internal listener (its
  `INTERNAL_LISTEN`, always an address and a port, such as
  `172.31.187.2:8081`), and `HEARTH_MAIL_HEARTH_NETWORK` the Docker
  network the two share. It is never published through the reverse proxy.
- A short or unreadable key, or a URL with a path, stops the server as it
  starts and says why in `docker compose logs server`. Without the
  channel the server receives and delivers mail but signs no mailbox in.

## Backing up

PostgreSQL holds every message, folder, account and setting. Hearth
backs it up from Administration > Backups, reading it over the private
channel as a role that may only read. Without Hearth's backup, `backup.sh`
saves a dump of it, taken while the server goes on working, and this
folder's settings to a [restic](https://restic.net) repository:
encrypted, and after the first night only what changed. Hearth's manual
has the steps for both and the restore, for the two servers together
([Backing up the mail](https://docs.hearthsuite.cloud/admin/mail-server.html#backing-up-the-mail)).

`hearth-mail --export` is not used for it: it reads the store one part
after the other, so mail that arrives meanwhile can be half in the
export. It is sound only while nothing changes, for a move from one store
to another with the mail ports closed.

## If the proxy is blocked

A visitor who asks for a known attack path (`/index.php`, say) is blocked
for 30 days. `HEARTH_MAIL_HTTP_USE_FORWARDED` (set in
docker-compose.yml) makes that the visitor and not the proxy. On a server
that ran without it, the proxy itself may be blocked: everything over
https fails, also Administration > Mailboxes in Hearth, and the log says
"Blocked IP address" with an address of a Docker network. Add the
setting, then list and lift the blocks from inside the server's network:

    inside() {
      docker compose exec -T server curl -sS -H "Authorization: Bearer $(cat secrets/admin-api-key)" \
        -H 'Content-Type: application/json' \
        --data "{\"using\":[\"urn:ietf:params:jmap:core\",\"urn:hearth-mail:jmap\"],\"methodCalls\":[[$1,\"0\"]]}" \
        http://127.0.0.1:8080/jmap/
    }
    inside '"x:BlockedIp/get",{"ids":null}'
    inside '"x:BlockedIp/set",{"destroy":["<id>"]}'

## Calendars and contacts on phones, from Hearth

A phone set up with an Exchange account gets mail from this server and
calendars, contacts and tasks from Hearth, through the server's DAV
bridge. `docker-compose.dav.yml` turns it on: remove the marks from
`HEARTH_MAIL_DAV_URL` (Hearth's address and port on the shared network)
and `COMPOSE_FILE` in `.env`, then run `docker compose up -d`. The phone's own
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

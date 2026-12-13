# Hearth Mail

The mail server of the Hearth suite. Hearth owns the mailboxes and signs
every mail program in: people use a Hearth app password in Thunderbird,
Apple Mail, Outlook or a phone, and Hearth Mail asks Hearth whether it is
good. Hearth Mail holds and delivers the mail; Hearth keeps contacts,
calendars and files.

Hearth Mail is a fork of [inbuxa](https://git.coffeylabs.org/inbuxa/inbuxa-server)
27.1-rc.39, itself a fork of Stalwart, with calendars, contacts and files
taken out. It is maintained on its own from that point.

## What it does

- JMAP for mail with push, IMAP4rev2 and IMAP4rev1, POP3.
- SMTP: receiving on port 25, submission on 465 and 587, outbound
  delivery with queues, DANE, MTA-STS and REQUIRETLS.
- DKIM, SPF, DMARC and ARC checks and signing; DMARC and TLS reports.
- Exchange ActiveSync (14.1 and 16.1) for iPhone Mail, Outlook mobile and
  Android, with calendars, contacts and tasks read from Hearth.
- Sieve filters and vacation replies (ManageSieve or JMAP).
- A spam filter with rules, DNS blocklists and a learned model; mail from
  a sender in the recipient's Hearth contacts skips the spam folder.
- Users, groups, shared mailboxes, domains and tenants; mailing lists and
  masked addresses; quotas.
- Undelete, legal holds, account locks with delegates, data loss
  prevention rules and an audit log.
- ACME certificates, and DNS records published at the domain's provider.
- A management API (JMAP), used by Hearth's Administration.

Calendars, contacts, files and sign-in are Hearth's;
docs/integration.md shows how the two fit together.

## Running

The examples in deploy/ run the server with PostgreSQL and its own DNS
resolver, joined to Hearth:

- Docker Compose: deploy/compose/README.md takes a new machine to a
  running server.
- Kubernetes: the Helm chart in deploy/helm/hearth-mail
  (deploy/helm/README.md).

deploy/README.md has the image, the stores, every `HEARTH_MAIL_*`
setting, mail client setup and the limits the server ships with.

## Building

    ci/cargo.sh build -p hearth-mail --locked   # a dev build
    ci/build-image.sh                           # the release image, hearth-mail:<commit>
    ci/e2e.sh build                             # end-to-end tests on an image built from the checkout

docs/building.md has the toolchain, the test suites and CI.

## Documentation

- deploy/README.md: running, settings, stores, mail clients, limits.
- docs/integration.md: sign-in, contacts, calendars and administration
  with Hearth.
- docs/activesync.md: Exchange ActiveSync and Autodiscover.
- docs/building.md: builds, images, tests, CI and the public copy.
- docs/spec/: feature specifications.
- The Hearth suite's documentation: https://docs.hearthsuite.cloud

## License and credits

Free software under the [GNU Affero General Public License, version
3](./LICENSES/AGPL-3.0-only.txt).

Hearth Mail is a fork of inbuxa (Coffey Labs), which started as a fork of
Stalwart (Stalwart Labs LLC). Their copyright notices stay on every file
they cover. A few files carry code from other projects under MIT or BSD
licenses, which stays under those licenses; THIRD-PARTY.md lists it with its
notices. Stalwart is a trademark of Stalwart Labs LLC. Hearth Mail is not
affiliated with Stalwart Labs or Coffey Labs.

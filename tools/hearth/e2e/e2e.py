#!/usr/bin/env python3
"""End-to-end checks beyond smoke.py, on the test bed of tools/hearth/e2e/run.sh.

Run after smoke.py (which bootstraps the instance and leaves the
administrator's API key in $HM_PROOF_DIR/admin). Every mailbox signs in
through Hearth: the run's passwords are Hearth app passwords the stand-in
for Hearth (hearth.py) is told to accept. Needs dkimpy, dnspython and
websockets (a venv: `pip install dkimpy pynacl dnspython websockets`).

What it checks, one line each:

- Outbound: submission to an outside address goes through the queue to
  the sink (the MX of remote.example.net, found through the test resolver), over
  STARTTLS (the remote's certificate is self-signed: the first attempt
  refuses it, the retry two minutes later delivers), and both DKIM signatures (RSA and Ed25519) verify against the
  keys the server holds; an address the remote refuses bounces back as a
  delivery report; a vacation reply leaves for an outside sender.
- Inbound authentication: mail from example.net (SPF pass, signed with
  its DKIM key, DMARC pass) lands in the Inbox with an
  Authentication-Results header saying so; mail claiming example.org or the
  server's own domain from an address their SPF doesn't allow goes to Junk
  with dmarc=fail, never refused: the shipped settings check senders
  "relaxed" and the spam filter has no reject score (the maintainer, 2026-11-25:
  "please don't reject, don't want to lose mails").
- Contacts from Hearth: the server is started with the channel to a
  stand-in for Hearth's internal listener (hearth.py). Spam-scored mail
  from a DMARC-verified sender Hearth says is in the recipient's contacts
  lands in the Inbox with reason=card-exists; the same from a sender it
  doesn't know goes to Junk; when the stand-in refuses the server's key
  (401) the sender counts as not known and the server logs the failure.
- Hearth app passwords: a password only the stand-in for Hearth knows
  signs a person in to IMAP, SMTP submission (the message arrives),
  ActiveSync, JMAP (mailboxes and a query; the registry is refused), POP3
  and ManageSieve, Hearth is told which protocol, and each protocol
  asks once; a password Hearth doesn't know is refused; under Hearth's
  lockout the mail program is told to try again later; neither the app
  password nor the key is in the server's log.
- Big messages: a 30 MB attachment survives submission, IMAP and JMAP
  byte for byte; a message over the 100 MB SMTP limit is refused.
- Quotas: JMAP Quota/get and IMAP GETQUOTAROOT report the limit and the
  use, also when the account is over it; mail to a full mailbox is refused
  at RCPT with 452 4.2.2 (temporary: the sender retries); mail that would
  push a mailbox with room over its quota is taken and held in the queue,
  not stored; IMAP APPEND over quota gets NO [OVERQUOTA].
- Search: IMAP SEARCH and JMAP text search find a word in the body of one
  message among 2,000.
- Push: JMAP over WebSocket reports a delivery.
- No server-made app passwords: x:AppPassword is no object any more, and
  a password set on the account itself opens nothing.
- Discovery: Thunderbird autoconfig, Outlook POX Autodiscover.
- Sessions: the server has no inbound throttle, and 40 SMTP sessions
  opened at once from one address (an office, a carrier's NAT, a busy
  sending server) are all accepted, on port 25 and on submission. The
  other checks open their sessions as fast as they like, too.

Exit status 0 when every check passed.
"""
import asyncio
import base64
import hashlib
import imaplib
import json
import os
import poplib
import secrets
import socket
import smtplib
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email import message_from_bytes, policy
from email.message import EmailMessage

import dkim
import websockets

DIR = os.environ.get('HM_PROOF_DIR', '/srv/hearth-mail-proof')
HTTP = 'http://127.0.0.1:28080'
HOST = '127.0.0.1'
PORTS = dict(smtp=22525, submissions=22465, submission=22587, imaps=22993, pop3s=22995,
             sieve=24190)
USING = ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail',
         'urn:ietf:params:jmap:submission', 'urn:ietf:params:jmap:vacationresponse',
         'urn:ietf:params:jmap:quota']
REGISTRY = ['urn:ietf:params:jmap:core', 'urn:hearth-mail:jmap:registry']

results = []


def check(ok, what, detail=''):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {what}{('  -- ' + str(detail)) if detail and not ok else ''}",
          flush=True)
    if not ok:
        server_log()
    return ok


# What a failure's server log shows: sessions, delivery, the queue, the
# spam filter, limits and every warning or error; the warnings the bed
# always has (no TLS certificate, no ASN/Geo download) would crowd it out.
KEEP_IN_LOG = ('smtp.', 'delivery.', 'queue.', 'spam.', 'limit', 'security.', 'WARN', 'ERROR')
NOISE_IN_LOG = ('tls.no-certificates-available', 'ASN/Geo')


def server_log(seconds=90, lines=80):
    """After a failure: the server's own log of the last moments, which says
    why a session was refused or dropped (the bed and its log are removed at
    the end of the run). Routine lines are left out."""
    try:
        out = subprocess.run(['docker', 'logs', '--since', f'{seconds}s',
                              os.environ.get('HM_PROOF_SERVER', 'hmproof-server')],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as err:
        note(f'server log: {err!r}')
        return
    keep = sorted(line for line in (out.stdout + out.stderr).splitlines()
            if any(word in line for word in KEEP_IN_LOG) and not any(word in line for word in NOISE_IN_LOG))
    for line in keep[-lines:]:
        note(f'server: {line[:400]}')


def note(text):
    print(f'      {text}', flush=True)


def tls():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def authorization(auth):
    """The Authorization header: an API key (a string) as a bearer token, a
    (login, password) pair as Basic."""
    if isinstance(auth, str):
        return 'Bearer ' + auth
    return 'Basic ' + base64.b64encode(f'{auth[0]}:{auth[1]}'.encode()).decode()


def http(method, path, body=None, auth=None, headers=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(HTTP + path, method=method, data=data)
    if body is not None:
        req.add_header('Content-Type', 'application/json')
    if auth:
        req.add_header('Authorization', authorization(auth))
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def jmap(auth, calls, using=USING):
    status, body = http('POST', '/jmap/', {'using': using, 'methodCalls': calls}, auth)
    if status != 200:
        raise RuntimeError(f'JMAP {status}: {body[:300]!r}')
    return json.loads(body)['methodResponses']


def wait_for(fn, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.5)
    return fn()


def account_id(auth):
    status, body = http('GET', '/jmap/session', auth=auth)
    return json.loads(body)['primaryAccounts']['urn:ietf:params:jmap:mail']


def imap(user):
    m = imaplib.IMAP4_SSL(HOST, PORTS['imaps'], ssl_context=tls())
    m.login(*user)
    return m


def imap_count(user, mailbox='INBOX'):
    with imap(user) as m:
        typ, data = m.select(f'"{mailbox}"', readonly=True)
        return int(data[0]) if typ == 'OK' else -1


def imap_find(user, text, mailbox='INBOX', field='SUBJECT'):
    """The raw message whose `field` (an IMAP SEARCH key: SUBJECT, BODY)
    holds this text in the mailbox, or None."""
    with imap(user) as m:
        if m.select(f'"{mailbox}"', readonly=True)[0] != 'OK':
            return None
        _, data = m.search(None, field, f'"{text}"')
        hits = data[0].split()
        if not hits:
            return None
        _, data = m.fetch(hits[-1], '(BODY.PEEK[])')
        return data[0][1]


def submit(user, msg, port='submission'):
    if port == 'submissions':
        with smtplib.SMTP_SSL(HOST, PORTS['submissions'], context=tls(), timeout=300) as s:
            s.login(*user)
            s.send_message(msg)
    else:
        with smtplib.SMTP(HOST, PORTS['submission'], timeout=300) as s:
            s.starttls(context=tls())
            s.login(*user)
            s.send_message(msg)


def message(frm, to, subject, body='Hello from the end-to-end run.'):
    msg = EmailMessage()
    msg['From'], msg['To'], msg['Subject'] = frm, to, subject
    msg['Message-ID'] = f'<{secrets.token_hex(8)}@{frm.split("@")[1]}>'
    msg['Date'] = time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())
    msg.set_content(body)
    return msg


# --------------------------------------------------------------- setup ----

def admin_creds():
    """The administrator's API key, which smoke.py left."""
    return open(f'{DIR}/admin').read().strip()


def hearth_passwords(add):
    """Tells the stand-in for Hearth to accept these Hearth app passwords
    ({login: {password: account}}) from now on, as smoke.py does: kept in
    hearth/base-passwords.json, which hearth_state() always keeps."""
    path = f'{DIR}/hearth/base-passwords.json'
    base = json.load(open(path)) if os.path.exists(path) else {}
    for login, passwords in add.items():
        base.setdefault(login, {}).update(passwords)
    with open(path, 'w') as f:
        json.dump(base, f)
    state = json.load(open(f'{DIR}/hearth/state.json'))
    hearth_state({k: v for k, v in state.items() if k != 'passwords'})


def registry(admin, method, args):
    return jmap(admin, [[method, args, '0']], REGISTRY)[0]


def setup(admin):
    """The run's accounts: made once per test bed, then read back from
    $HM_PROOF_DIR/e2e-users.json, so single sections can be run again."""
    if os.path.exists(f'{DIR}/e2e-users.json'):
        return None, {k: tuple(v) for k, v in json.load(open(f'{DIR}/e2e-users.json')).items()}
    domains = {d['name']: d['id'] for d in registry(admin, 'x:Domain/get', {'ids': None})[1]['list']}
    users = {}
    for name, domain in (('erin', 'alpha.test'), ('frank', 'beta.test'), ('gina', 'alpha.test')):
        secret = 'hearth-' + secrets.token_urlsafe(18)
        r = registry(admin, 'x:Account/set', {'create': {'n': {
            '@type': 'User', 'name': name, 'domainId': domains[domain],
            'description': f'{name.title()} Test'}}})
        made = r[1].get('created', {}).get('n')
        if not made:
            sys.exit(f'create {name}: {json.dumps(r)[:400]}')
        users[name] = (f'{name}@{domain}', secret, made['id'])
    # The ActiveSync replays' two people (tools/activesync/replay.py), in
    # the domain their session files name.
    r = registry(admin, 'x:Domain/set', {'create': {'d': {
        'name': 'example.com', 'certificateManagement': {'@type': 'Manual'},
        'dnsManagement': {'@type': 'Manual'}}}})
    domains['example.com'] = r[1]['created']['d']['id']
    for name, full in (('ann', 'Ann Archer'), ('bob', 'Bob Baker')):
        secret = 'hearth-' + secrets.token_urlsafe(18)
        r = registry(admin, 'x:Account/set', {'create': {'n': {
            '@type': 'User', 'name': name, 'domainId': domains['example.com'], 'description': full}}})
        users[name] = (f'{name}@example.com', secret, r[1]['created']['n']['id'])
    # Their passwords are Hearth app passwords: Hearth (the stand-in) knows them
    hearth_passwords({u[0]: {u[1]: u[0]} for u in users.values()})
    return domains, users


# ------------------------------------------------------------ outbound ----

def sink_files():
    return sorted(f for f in os.listdir(f'{DIR}/sink') if f.endswith('.json'))


def sink_wait(subject, seconds=200):
    """The (envelope, raw message) the sink got with this subject."""
    def find():
        for name in sink_files():
            raw = open(f'{DIR}/sink/{name[:-5]}.eml', 'rb').read()
            if f'Subject: {subject}'.encode() in raw:
                return json.load(open(f'{DIR}/sink/{name}')), raw
        return None
    return wait_for(find, seconds)


def dkim_keys(admin):
    """'<selector>._domainkey.<domain>.' -> the TXT record the server
    publishes for it (it would, with real DNS), built from its own keys."""
    domains = {d['id']: d['name'] for d in registry(admin, 'x:Domain/get', {'ids': None})[1]['list']}
    keys = {}
    for sig in registry(admin, 'x:DkimSignature/get', {'ids': None})[1]['list']:
        kind = 'ed25519' if 'Ed25519' in sig['@type'] else 'rsa'
        name = f"{sig['selector']}._domainkey.{domains[sig['domainId']]}."
        keys[name] = f"v=DKIM1; k={kind}; p={sig['publicKey']}".encode()
    return keys, domains


def tls_invalid_certs(admin, allow):
    """Sets allowInvalidCerts on the default outbound TLS strategy."""
    strategies = registry(admin, 'x:MtaTlsStrategy/get', {'ids': None})[1]['list']
    default = next(t['id'] for t in strategies if t['name'] == 'default')
    registry(admin, 'x:MtaTlsStrategy/set', {'update': {default: {'allowInvalidCerts': allow}}})
    time.sleep(2)


def outbound_checks(admin, users):
    erin, frank = users['erin'], users['frank']
    keys, domains = dkim_keys(admin)
    note('DKIM keys held: ' + ', '.join(sorted(keys)))
    subject = f'Outbound {secrets.token_hex(4)}'
    submit(erin[:2], message(erin[0], 'someone@remote.example.net', subject))
    got = sink_wait(subject)
    if not check(got, 'outbound: submission to someone@remote.example.net reaches the remote MX (via MX lookup)'):
        return
    env, raw = got
    check(env['from'] == erin[0] and env['to'] == ['someone@remote.example.net'],
          'outbound: envelope MAIL FROM and RCPT TO as sent', env)
    check(env['ehlo'] == 'mail.alpha.test', 'outbound: EHLO is the mail host name', env['ehlo'])
    check(env['tls'], 'outbound: STARTTLS used to the remote MX (opportunistic, self-signed remote)', env)
    sigs = [line for line in raw.split(b'\r\n') if line.lower().startswith(b'dkim-signature:')]
    verified = dkim.verify(raw, dnsfunc=lambda name, timeout=5: keys.get(name.decode() if isinstance(name, bytes) else name))
    check(len(sigs) >= 2 and verified,
          f'outbound: DKIM-signed ({len(sigs)} signatures) and the signature verifies with the published key',
          f'{len(sigs)} signatures, verify={verified}')
    # Every signature, one by one (dkim.verify checks the first only).
    d = dkim.DKIM(raw)
    ok_each = []
    for i in range(len(sigs)):
        try:
            ok_each.append(d.verify(idx=i, dnsfunc=lambda name, timeout=5: keys.get(
                name.decode() if isinstance(name, bytes) else name)))
        except Exception as err:
            ok_each.append(f'{err}')
    check(all(x is True for x in ok_each), 'outbound: every DKIM signature (RSA and Ed25519) verifies',
          ok_each)

    # The default TLS strategy refuses the sink's self-signed certificate on
    # the first attempt and the retry (the "invalid-tls" strategy) delivers
    # two minutes later, as above. For the rest of the run the default
    # strategy accepts it, so each outbound check doesn't wait two minutes.
    tls_invalid_certs(admin, True)

    # The second domain: was it given DKIM keys when it was created?
    subject = f'Outbound beta {secrets.token_hex(4)}'
    submit(frank[:2], message(frank[0], 'someone@remote.example.net', subject))
    got = sink_wait(subject)
    beta_signed = got and b'd=beta.test' in got[1]
    check(beta_signed, 'outbound: a domain added later (beta.test) signs its mail with its own DKIM key',
          'no DKIM signature with d=beta.test' if got else 'not delivered')

    # A refused address bounces back as a delivery report.
    subject = f'Bounce {secrets.token_hex(4)}'
    submit(erin[:2], message(erin[0], 'reject-me@remote.example.net', subject))
    dsn = wait_for(lambda: imap_find(erin[:2], 'Failed to deliver'), 200)
    check(dsn and subject.encode() in dsn and b'550' in dsn,
          'outbound: a 550 from the remote comes back as a bounce (DSN) with the reason',
          (dsn or b'no DSN in the Inbox')[:300])


def vacation_checks(users):
    gina = users['gina']
    acct = account_id(gina[:2])
    r = jmap(gina[:2], [['VacationResponse/set', {'accountId': acct, 'update': {'singleton': {
        'isEnabled': True, 'subject': 'Away', 'textBody': 'Back on Monday.'}}}, 'v']])
    check('singleton' in (r[0][1].get('updated') or {}), 'JMAP VacationResponse/set turns the auto-reply on',
          json.dumps(r[0])[:300])
    subject = f'Vacation probe {secrets.token_hex(4)}'
    with smtplib.SMTP(HOST, PORTS['smtp'], timeout=30) as s:
        s.ehlo('client.example.net')
        s.send_message(signed(message('pat@example.net', gina[0], subject)),
                       from_addr='pat@example.net')
    # The reply goes to pat@example.net, whose MX is the sink.
    got = sink_wait('Away')
    check(got and got[0]['to'] == ['pat@example.net'] and b'Back on Monday' in got[1],
          'vacation: the auto-reply reaches the outside sender', got[0] if got else 'none')
    jmap(gina[:2], [['VacationResponse/set', {'accountId': acct, 'update': {'singleton': {
        'isEnabled': False}}}, 'v']])


# ------------------------------------------------------------- inbound ----

def signed(msg):
    raw = msg.as_bytes(policy=policy.SMTP)
    key = open(f'{DIR}/keys/outside.key', 'rb').read()
    sig = dkim.sign(raw, b's1', b'example.net', key,
                    include_headers=[b'From', b'To', b'Subject', b'Date', b'Message-ID'])
    return message_from_bytes(sig + raw, policy=policy.SMTP)


def deliver_25(frm, to, msg, helo='client.example.net'):
    """Sends as an outside server on port 25; returns None or the refusal."""
    try:
        with smtplib.SMTP(HOST, PORTS['smtp'], timeout=60) as s:
            s.ehlo(helo)
            if 'STARTTLS' in s.esmtp_features.get('starttls', 'STARTTLS').upper():
                s.starttls(context=tls())
                s.ehlo(helo)
            s.send_message(msg, from_addr=frm, to_addrs=[to])
        return None
    except smtplib.SMTPException as err:
        return err


def inbound_checks(users):
    erin = users['erin']
    subject = f'Signed from outside {secrets.token_hex(4)}'
    msg = signed(message('pat@example.net', erin[0], subject, 'A normal note between colleagues about the agenda.'))
    err = deliver_25('pat@example.net', erin[0], msg)
    check(err is None, 'inbound: signed mail from example.net accepted on 25 (with STARTTLS)', err)
    raw = wait_for(lambda: imap_find(erin[:2], subject))
    if not check(raw, 'inbound: it is filed in the Inbox (not Junk)',
                 'Junk' if imap_find(erin[:2], subject, 'Junk Mail') else 'not found'):
        raw = imap_find(erin[:2], subject, 'Junk Mail') or b''
    head = raw.split(b'\r\n\r\n', 1)[0].decode(errors='replace')
    auth = ' '.join(l for l in head.replace('\r\n\t', ' ').replace('\r\n ', ' ').split('\r\n')
                    if l.lower().startswith('authentication-results'))
    for word in ('spf=pass', 'dkim=pass', 'dmarc=pass', 'iprev=pass'):
        check(word in auth, f'inbound: Authentication-Results has {word}', auth[:400])
    check('Received-SPF: pass' in head, 'inbound: Received-SPF: pass', head[:200])
    spam = [l for l in head.split('\r\n') if l.lower().startswith('x-spam-status')]
    note(f'spam status of the good message: {spam}')

    # DMARC p=reject: example.org's SPF allows nobody here, no signature.
    # The result is recorded and the spam filter scores it
    # (DMARC_POLICY_REJECT): the message goes to Junk, not the Inbox, and is
    # never refused (a refusal in error would lose real mail).
    def spoof(frm, label):
        subject = f'{label} {secrets.token_hex(4)}'
        err = deliver_25(frm, erin[0], message(frm, erin[0], subject))
        junk = wait_for(lambda: imap_find(erin[:2], subject, 'Junk Mail'), 8)
        inbox = imap_find(erin[:2], subject)
        return err, inbox, junk
    err, inbox, junk = spoof('ceo@example.org', 'Spoofed')
    check(err is None and not inbox and junk and b'dmarc=fail' in junk,
          'inbound: mail failing DMARC p=reject goes to Junk with dmarc=fail, not refused',
          f'refused: {err}' if err else f'inbox={bool(inbox)} junk={bool(junk)}')
    err, inbox, junk = spoof('boss@alpha.test', 'Own domain forged')
    check(err is None and not inbox and junk and b'dmarc=fail' in junk,
          "inbound: mail forging the server's own domain from outside goes to Junk, not refused",
          f'refused: {err}' if err else f'inbox={bool(inbox)} junk={bool(junk)}')
    # The shipped setting itself: DMARC checked on the MX port, relaxed,
    # never strict (the maintainer, 2026-11-25: "please don't reject, don't want to
    # lose mails"; docs/decisions.md, "Junk, not refusal").
    admin = admin_creds()
    auth = registry(admin, 'x:SenderAuth/get', {'ids': ['singleton']})[1]['list'][0]
    outcomes = {key: [m['then'] for m in auth[key]['match'].values()] + [auth[key]['else']]
                for key in ('dmarcVerify', 'spfFromVerify', 'spfEhloVerify', 'dkimVerify',
                            'reverseIpVerify', 'arcVerify')}
    check(all(o in ('relaxed', 'disable') for v in outcomes.values() for o in v)
          and 'relaxed' in outcomes['dmarcVerify'],
          'inbound: shipped sender checks are relaxed (Junk, never refused in the session)', outcomes)
    spam = registry(admin, 'x:SpamSettings/get', {'ids': ['singleton']})[1]['list'][0]
    check(not spam.get('scoreReject') and not spam.get('scoreDiscard'),
          'spam filter: shipped with no reject or discard score (spam goes to Junk)', spam)

    # A signed message changed in transit: DKIM fails, SPF still passes,
    # so DMARC passes on SPF (as it should) and the message is accepted.
    subject = f'Tampered {secrets.token_hex(4)}'
    msg = signed(message('pat@example.net', erin[0], subject, 'Original body.'))
    raw = msg.as_bytes(policy=policy.SMTP).replace(b'Original body.', b'Changed body.')
    with smtplib.SMTP(HOST, PORTS['smtp'], timeout=60) as s:
        s.ehlo('client.example.net')
        s.sendmail('pat@example.net', [erin[0]], raw)
    got = wait_for(lambda: imap_find(erin[:2], subject) or imap_find(erin[:2], subject, 'Junk Mail'))
    head = (got or b'').split(b'\r\n\r\n', 1)[0].decode(errors='replace').replace('\r\n\t', ' ')
    # mail-auth reports a body hash mismatch as "neutral (body hash did not
    # verify)"; RFC 6376 6.3 calls it a failure. Either way it is not a pass,
    # which is what DMARC and the spam filter look at.
    check(got and ('dkim=fail' in head or 'dkim=neutral (body hash did not verify)' in head),
          'inbound: a message changed after signing does not pass DKIM', head[:400])


# ------------------------------------------------- contacts from Hearth ----

# The spam filter's test pattern: any message carrying it scores as spam.
GTUBE = 'XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'


def hearth_state(state):
    """What the stand-in for Hearth answers from now on (hearth.py). The
    bed's own passwords (hearth/base-passwords.json: every account's) stay
    accepted beside those given, so the other sections keep signing in."""
    path = f'{DIR}/hearth/base-passwords.json'
    passwords = json.load(open(path)) if os.path.exists(path) else {}
    for login, given in state.get('passwords', {}).items():
        passwords.setdefault(login, {}).update(given)
    with open(f'{DIR}/hearth/state.json', 'w') as f:
        json.dump({**state, 'passwords': passwords}, f)


def hearth_requests():
    """Every request the stand-in got so far."""
    try:
        with open(f'{DIR}/hearth/requests.jsonl') as f:
            return [json.loads(line) for line in f if line.strip()]
    except OSError:
        return []


def server_logs():
    out = subprocess.run(['docker', 'logs', 'hmproof-server'], capture_output=True, text=True)
    return out.stdout + out.stderr


def spam_status(raw):
    """The X-Spam-Status header of a raw message, for a failure's detail."""
    head = (raw or b'').split(b'\r\n\r\n', 1)[0].decode(errors='replace').replace('\r\n\t', ' ')
    return next((l for l in head.split('\r\n') if l.lower().startswith('x-spam-status')), '')


def contacts_checks(users):
    erin = users['erin']
    if not check(os.path.exists(f'{DIR}/hearth/key'),
                 "contacts: the bed has the stand-in for Hearth (run.sh up)"):
        return
    # Hearth knows pat and sam as erin's contacts, and nobody else.
    hearth_state({'known': {erin[0]: ['pat@example.net', 'sam@example.net']}})

    def spam_from(sender, label):
        """Sends a signed (DMARC pass) message that scores as spam; returns
        (refusal, the copy in the Inbox, the copy in Junk)."""
        # The filter scores the pattern (GTUBE_TEST, 1000) only when it is
        # the whole Subject (spam-filter analysis/subject.rs), so the run's
        # own tag goes in the body and the message is found by its body
        tag = f'{label} {secrets.token_hex(4)}'
        msg = signed(message(sender, erin[0], GTUBE, f'A note about the plan. {tag}\n'))
        err = deliver_25(sender, erin[0], msg)

        def find(mailbox):
            return imap_find(erin[:2], tag, mailbox, 'BODY')
        found = wait_for(lambda: find('INBOX') or find('Junk Mail'), 30)
        return err, find('INBOX'), find('Junk Mail') if found else None

    def asked_about(sender):
        return [r for r in hearth_requests()
                if r['path'] == '/internal/mail/contacts/known' and r['query'].get('emails') == sender]

    err, inbox, junk = spam_from('pat@example.net', 'Known sender')
    check(err is None and inbox and not junk and b'X-Spam-Status: No, reason=card-exists' in inbox,
          'contacts: spam-scored mail from a sender Hearth knows lands in the Inbox (reason=card-exists)',
          f'refused: {err}' if err else f'inbox={bool(inbox)} junk={bool(junk)} {spam_status(inbox or junk)}')
    asked = asked_about('pat@example.net')
    check(len(asked) == 1 and asked[0]['method'] == 'GET' and asked[0]['authorized']
          and asked[0]['query'].get('account') == erin[0] and asked[0]['status'] == 200,
          "contacts: Hearth was asked once, with the key, for the mailbox's own address", asked)

    err, inbox, junk = spam_from('pat@example.net', 'Known sender again')
    check(inbox and len(asked_about('pat@example.net')) == 1,
          'contacts: a second message from that sender is answered from the cache (no second request)',
          f'inbox={bool(inbox)} requests={len(asked_about("pat@example.net"))}')

    err, inbox, junk = spam_from('mallory@example.net', 'Unknown sender')
    check(err is None and junk and not inbox and b'X-Spam-Status: Yes' in junk,
          "contacts: the same from a sender Hearth doesn't know goes to Junk",
          f'refused: {err}' if err else f'inbox={bool(inbox)} junk={bool(junk)}')
    check(len(asked_about('mallory@example.net')) == 1, 'contacts: Hearth was asked about that sender too',
          asked_about('mallory@example.net'))

    # The stand-in now expects another key, so the server's is refused with
    # 401. sam is a contact, but the answer can't be had: not known.
    key = open(f'{DIR}/hearth/key').read()
    with open(f'{DIR}/hearth/key', 'w') as f:
        f.write(secrets.token_urlsafe(36))
    try:
        err, inbox, junk = spam_from('sam@example.net', 'Refused key')
    finally:
        with open(f'{DIR}/hearth/key', 'w') as f:
            f.write(key)
    asked = asked_about('sam@example.net')
    check(err is None and junk and not inbox and len(asked) == 1 and asked[0]['status'] == 401,
          'contacts: with the key refused (401) the sender counts as not known: Junk',
          f'refused: {err}' if err else f'inbox={bool(inbox)} junk={bool(junk)} asked={asked}')
    logs = server_logs()
    line = next((l for l in logs.splitlines() if 'Contacts lookup failed' in l and '401' in l), '')
    check(line, 'contacts: the server logs the refused lookup (spam.contacts-lookup-error, status 401)')
    check(key.strip() not in logs, "contacts: the channel's key is nowhere in the server's log")
    times = sorted(r['ms'] for r in hearth_requests() if r['status'] == 200)
    if times:
        note(f"stand-in's own time per answered request: median {times[len(times) // 2]} ms "
             f'of {len(times)}')


# ----------------------------------------------- Hearth app passwords ----

def imap_error(user):
    """What an IMAP sign-in is refused with, or None when it works."""
    try:
        with imap(user) as m:
            return None if m.select('INBOX', readonly=True)[0] == 'OK' else 'no INBOX'
    except imaplib.IMAP4.error as err:
        return str(err)


def pop3_error(user):
    """What a POP3 (TLS) sign-in is refused with, or None when it works."""
    try:
        m = poplib.POP3_SSL(HOST, PORTS['pop3s'], context=tls(), timeout=60)
        try:
            m.user(user[0])
            m.pass_(user[1])
            m.stat()
        finally:
            m.quit()
        return None
    except (poplib.error_proto, OSError) as err:
        return str(err)


def sieve_error(user):
    """What a ManageSieve sign-in (STARTTLS, then PLAIN) is refused with,
    or None when it works. RFC 5804, the few lines a client sends."""
    def read_reply(f):
        lines = []
        while True:
            line = f.readline().decode(errors='replace').rstrip('\r\n')
            if not line:
                return lines, 'EOF'
            lines.append(line)
            word = line.split(' ', 1)[0].upper()
            if word in ('OK', 'NO', 'BYE'):
                return lines, line
    try:
        with socket.create_connection((HOST, PORTS['sieve']), timeout=60) as raw:
            f = raw.makefile('rb')
            read_reply(f)
            raw.sendall(b'STARTTLS\r\n')
            _, last = read_reply(f)
            if not last.upper().startswith('OK'):
                return f'STARTTLS: {last}'
            with tls().wrap_socket(raw, server_hostname=HOST) as s:
                g = s.makefile('rb')
                read_reply(g)
                plain = base64.b64encode(f'\0{user[0]}\0{user[1]}'.encode()).decode()
                s.sendall(f'AUTHENTICATE "PLAIN" "{plain}"\r\n'.encode())
                _, last = read_reply(g)
                if last.upper().startswith('OK'):
                    s.sendall(b'LISTSCRIPTS\r\n')
                    _, listed = read_reply(g)
                    s.sendall(b'LOGOUT\r\n')
                    return None if listed.upper().startswith('OK') else f'LISTSCRIPTS: {listed}'
                return last
    except OSError as err:
        return str(err)


def hearth_password_checks(users):
    gina, erin = users['gina'], users['erin']
    if not check(os.path.exists(f'{DIR}/hearth/key'),
                 'hearth passwords: the bed has the stand-in for Hearth (run.sh up)'):
        return
    app = (gina[0], 'hearth-' + secrets.token_urlsafe(24))
    # A second one for the JMAP client: HTTP's own sign-in cache is keyed
    # on the Authorization header across the mail programs' paths, so with
    # the same password the JMAP request would be answered from the
    # ActiveSync sign-in and Hearth would never hear 'jmap'
    web = (gina[0], 'hearth-' + secrets.token_urlsafe(24))
    hearth_state({'passwords': {gina[0]: {app[1]: gina[0], web[1]: gina[0]}}})
    # Only what this section asks: gina's own password (also a Hearth app
    # password) signed her in for the sections before
    since = len(hearth_requests())

    def asked(protocol=None):
        return [r for r in hearth_requests()[since:] if r['path'] == '/internal/mail/auth'
                and r.get('login') == gina[0] and protocol in (None, r.get('protocol'))]

    err = imap_error(app)
    check(err is None, 'hearth passwords: IMAP sign-in with a password only Hearth knows', err)
    first = asked('imap')
    check(len(first) == 1 and first[0]['authorized'] and first[0]['status'] == 200
          and first[0].get('remoteIp'),
          "hearth passwords: Hearth was asked once, with the key, the protocol and the client's address",
          first)

    subject = f'Sent with a Hearth app password {secrets.token_hex(4)}'
    try:
        submit(app, message(gina[0], erin[0], subject))
        sent = True
    except smtplib.SMTPException as err:
        sent = err
    check(sent is True and wait_for(lambda: imap_find(erin[:2], subject), 30),
          'hearth passwords: SMTP submission sign-in, and the message arrives', sent)
    status, _ = http('OPTIONS', '/Microsoft-Server-ActiveSync', auth=app)
    check(status == 200, 'hearth passwords: ActiveSync sign-in (OPTIONS)', status)
    status, body = http('GET', '/jmap/session', auth=web)
    check(status == 200 and json.loads(body).get('username') == gina[0],
          'hearth passwords: JMAP (Basic) sign-in is the same account', status)
    # A yes is remembered per protocol (an IMAP yes never opens HTTP): one
    # request for each protocol, and a second IMAP sign-in asks nothing
    err = imap_error(app)
    check(err is None and len(asked()) == 4
          and sorted(r.get('protocol') for r in asked()) == ['activesync', 'imap', 'jmap', 'smtp'],
          'hearth passwords: one request per protocol, then answered from the cache',
          [r.get('protocol') for r in asked()])

    # JMAP beyond the session: mail methods work with the app password,
    # and the registry (management) is refused with the same credentials
    try:
        acct = account_id(web)
        r = jmap(web, [['Mailbox/get', {'accountId': acct}, 'm'],
                       ['Email/query', {'accountId': acct, 'limit': 5}, 'q']])
        worked = [c[0] for c in r] == ['Mailbox/get', 'Email/query']
    except (RuntimeError, KeyError, ValueError) as err:
        worked = err
    check(worked is True, 'hearth passwords: JMAP Mailbox/get and Email/query through /jmap', worked)
    status, body = http('POST', '/jmap/', {'using': REGISTRY,
                                           'methodCalls': [['x:Account/query', {}, '0']]}, web)
    refused = status in (401, 403) or (
        status == 200 and json.loads(body)['methodResponses'][0][0] == 'error')
    check(refused, 'hearth passwords: the same credentials are refused the registry (x:Account/query)',
          (status, body[:200]))
    # POP3 and ManageSieve, as mail programs use them
    err = pop3_error(app)
    check(err is None and len(asked('pop3')) == 1, 'hearth passwords: POP3 (TLS) sign-in, asked as pop3',
          err or asked('pop3'))
    err = sieve_error(app)
    check(err is None and len(asked('sieve')) == 1,
          'hearth passwords: ManageSieve sign-in, asked as sieve', err or asked('sieve'))

    # A second app password for the phone, so each protocol's own name
    # reaches Hearth (the cache is per login and password).
    phone = (gina[0], 'hearth-' + secrets.token_urlsafe(24))
    hearth_state({'passwords': {gina[0]: {app[1]: gina[0], phone[1]: gina[0]}}})
    before = len(asked('activesync'))
    status, _ = http('OPTIONS', '/Microsoft-Server-ActiveSync', auth=phone)
    check(status == 200 and len(asked('activesync')) == before + 1,
          'hearth passwords: a phone is announced to Hearth as activesync', asked('activesync'))
    desk = (gina[0], 'hearth-' + secrets.token_urlsafe(24))
    hearth_state({'passwords': {gina[0]: {app[1]: gina[0], phone[1]: gina[0], desk[1]: gina[0]}}})
    before = len(asked('smtp'))
    try:
        submit(desk, message(gina[0], erin[0], 'Sent with another Hearth app password'))
    except smtplib.SMTPException as err:
        check(False, 'hearth passwords: SMTP submission with its own app password', err)
    check(len(asked('smtp')) == before + 1, 'hearth passwords: submission is announced to Hearth as smtp',
          asked('smtp'))

    before = len(asked())
    err = imap_error((gina[0], 'unknown-' + secrets.token_urlsafe(12)))
    check(err and 'AUTHENTICATIONFAILED' in err and len(asked()) == before + 1
          and asked()[-1]['status'] == 401,
          "hearth passwords: a password Hearth doesn't know is refused, after asking Hearth", err)

    # Hearth's own lockout: try again later, not a wrong password, and
    # not a way in for a password Hearth would otherwise accept.
    fresh = (gina[0], 'hearth-' + secrets.token_urlsafe(24))
    hearth_state({'passwords': {gina[0]: {fresh[1]: gina[0]}}, 'locked': [gina[0]]})
    err = imap_error(fresh)
    check(err and 'UNAVAILABLE' in err, "hearth passwords: under Hearth's lockout IMAP says try later "
          '([UNAVAILABLE])', err)
    try:
        with smtplib.SMTP(HOST, PORTS['submission'], timeout=60) as s:
            s.starttls(context=tls())
            s.login(*fresh)
        code = 235
    except smtplib.SMTPAuthenticationError as err:
        code = err.smtp_code
    except smtplib.SMTPException as err:
        code = repr(err)
    check(code == 454, "hearth passwords: under Hearth's lockout submission answers 454", code)
    status, _ = http('GET', '/jmap/session', auth=fresh)
    check(status == 503, "hearth passwords: under Hearth's lockout HTTP answers 503", status)
    # The lockout is kept for the wait Hearth named (2 s from the stand-in)
    hearth_state({'passwords': {gina[0]: {fresh[1]: gina[0]}}})
    time.sleep(2.5)
    err = imap_error(fresh)
    check(err is None, 'hearth passwords: the lockout over, the same password signs in', err)

    logs = server_logs()
    check('Authenticated with a Hearth app password' in logs,
          'hearth passwords: the server logs such a sign-in as one (auth.success)')
    check('auth.sign-in-wait' in logs or 'Sign-in held back after wrong passwords' in logs,
          "hearth passwords: the server logs the sign-in Hearth held back (auth.sign-in-wait)")
    leaked = [p[1] for p in (app, web, phone, desk, fresh) if p[1] in logs]
    key = open(f'{DIR}/hearth/key').read().strip()
    check(not leaked and key not in logs,
          "hearth passwords: no app password and no key in the server's log")
    recorded = open(f'{DIR}/hearth/requests.jsonl').read()
    check(not any(p[1] in recorded for p in (app, web, phone, desk, fresh)),
          "hearth passwords: the stand-in's record holds no secret")
    times = sorted(r['ms'] for r in asked() if r['status'] == 200)
    if times:
        note(f"stand-in's own time per answered sign-in: median {times[len(times) // 2]} ms of {len(times)}")


# -------------------------------------------------------- big messages ----

def big_checks(users):
    erin, frank = users['erin'], users['frank']
    data = os.urandom(30 * 1024 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    subject = f'Big attachment {secrets.token_hex(4)}'
    msg = message(erin[0], frank[0], subject, 'A big file attached.')
    msg.add_attachment(data, maintype='application', subtype='octet-stream', filename='big.bin')
    t0 = time.time()
    try:
        submit(erin[:2], msg, 'submissions')
        sent = True
    except smtplib.SMTPException as err:
        sent = err
    check(sent is True, 'big: a 30 MB attachment is accepted on 465', sent)
    note(f'submission of {len(msg.as_bytes()) / 1e6:.1f} MB took {time.time() - t0:.1f} s')
    raw = wait_for(lambda: imap_find(frank[:2], subject), 120)
    got = None
    if raw:
        for part in message_from_bytes(raw, policy=policy.default).iter_attachments():
            got = part.get_content()
    check(got is not None and hashlib.sha256(got).hexdigest() == digest,
          'big: IMAP FETCH returns the attachment byte for byte')
    # JMAP: the attachment's blob downloads whole.
    acct = account_id(frank[:2])
    r = jmap(frank[:2], [['Email/query', {'accountId': acct, 'filter': {'subject': subject}}, 'q'],
                         ['Email/get', {'accountId': acct, '#ids': {'resultOf': 'q', 'name': 'Email/query',
                                                                    'path': '/ids'},
                                        'properties': ['attachments']}, 'g']])
    blobs = [a['blobId'] for e in r[1][1]['list'] for a in e['attachments']]
    ok = False
    if blobs:
        t0 = time.time()
        status, body = http('GET', f'/jmap/download/{acct}/{blobs[0]}/big.bin?accept=application/octet-stream',
                            auth=frank[:2])
        ok = status == 200 and hashlib.sha256(body).hexdigest() == digest
        note(f'JMAP download of 30 MB took {time.time() - t0:.1f} s')
    check(ok, 'big: JMAP download of the attachment blob is byte for byte')

    # Over the SMTP limit (100 MB): refused, not half-stored.
    huge = message(erin[0], frank[0], 'Too big')
    huge.add_attachment(os.urandom(80 * 1024 * 1024), maintype='application', subtype='octet-stream',
                        filename='huge.bin')
    try:
        submit(erin[:2], huge, 'submissions')
        refused = None
    except (smtplib.SMTPException, OSError) as err:
        refused = err
    check(refused is not None, 'big: a 108 MB message (80 MB base64-encoded) is refused at submission',
          'accepted')
    note(f'refusal: {str(refused)[:200]}')


# --------------------------------------------------------------- quota ----

def quota_checks(admin, users):
    frank = users['frank']
    r = registry(admin, 'x:Account/set', {'update': {frank[2]: {'quotas': {'maxDiskQuota': 40 * 1024 * 1024}}}})
    check(frank[2] in (r[1].get('updated') or {}), 'quota: 40 MB disk quota set on frank', json.dumps(r)[:300])
    time.sleep(2)
    acct = account_id(frank[:2])
    r = jmap(frank[:2], [['Quota/get', {'accountId': acct}, 'q']])
    quotas = r[0][1].get('list', [])
    octets = [q for q in quotas if q.get('resourceType') == 'octets']
    check(octets and octets[0].get('hardLimit') == 40 * 1024 * 1024,
          'quota: JMAP Quota/get reports the limit and use', json.dumps(r[0])[:300])
    if octets:
        note(f"used {octets[0].get('used', 0) / 1e6:.1f} MB of {octets[0]['hardLimit'] / 1e6:.0f} MB")
    # The same limit over IMAP (RFC 9208), in KiB.
    with imap(frank[:2]) as m:
        typ, data = m.getquotaroot('INBOX')
    text = b' '.join(x if isinstance(x, bytes) else b' '.join(x) for x in data[1] if x).decode()
    check(f'STORAGE {octets[0]["used"] // 1024 if octets else 0} {40 * 1024}' in text,
          'quota: IMAP GETQUOTAROOT reports the same limit (40960 KiB)', text)
    # frank holds the 30 MB message and is over his 40 MB: mail from
    # outside is refused when he is named as the recipient, with a
    # temporary code, so the sending server learns at once and retries.
    # Nothing is stored and nothing waits in our queue.
    def held_for_frank():
        queued = registry(admin, 'x:QueuedMessage/query', {})[1].get('ids', [])
        if not queued:
            return []
        got = registry(admin, 'x:QueuedMessage/get', {'ids': queued})[1].get('list', [])
        return [q for q in got if frank[0] in json.dumps(q)]

    def big(subject):
        msg = message('pat@example.net', frank[0], subject)
        msg.add_attachment(os.urandom(11 * 1024 * 1024), maintype='application', subtype='octet-stream',
                           filename='x.bin')
        return signed(msg)

    subject = f'Over quota {secrets.token_hex(4)}'
    started = time.time()
    err = deliver_25('pat@example.net', frank[0], big(subject))
    took = time.time() - started
    refusal = ''
    if isinstance(err, smtplib.SMTPRecipientsRefused):
        code, text = err.recipients.get(frank[0], (0, b''))
        refusal = f'{code} {text.decode(errors="replace")}'
    time.sleep(3)
    check(refusal.startswith('452 4.2.2') and not imap_find(frank[:2], subject) and not held_for_frank(),
          'quota: mail to a full mailbox is refused at RCPT with 452 4.2.2, not stored, not queued',
          f'session: {err}; stored: {bool(imap_find(frank[:2], subject))}; queued: {len(held_for_frank())}')
    note(f'the refused session took {took:.2f} s')
    # With room left (5 MB) the recipient is taken: the size isn't known
    # at RCPT. The 15 MB message then doesn't fit, is held in the queue
    # with a temporary "mailbox full" and retried, never stored over the
    # limit. The sender gets a delay notice after a day and a bounce when
    # it expires.
    used = octets[0].get('used', 0) if octets else 0
    registry(admin, 'x:Account/set', {'update': {frank[2]: {'quotas': {'maxDiskQuota': used + 5 * 1024 * 1024}}}})
    time.sleep(2)
    subject = f'Would not fit {secrets.token_hex(4)}'
    err = deliver_25('pat@example.net', frank[0], big(subject))
    time.sleep(3)
    held = held_for_frank()
    check(err is None and not imap_find(frank[:2], subject) and held,
          'quota: mail that would push a mailbox over its quota is taken, not stored, and stays in the queue',
          f'session: {err}; stored: {bool(imap_find(frank[:2], subject))}; queued: {len(held)}')
    for q in held:
        registry(admin, 'x:QueuedMessage/set', {'destroy': [q['id']]})
    with imap(frank[:2]) as m:
        typ, data = m.append('INBOX', None, None, b'Subject: big\r\n\r\n' + b'x' * (12 * 1024 * 1024))
    check(typ == 'NO' and b'QUOTA' in b' '.join(data).upper(), 'quota: IMAP APPEND over quota gets NO [OVERQUOTA]',
          f'{typ} {data}')
    registry(admin, 'x:Account/set', {'update': {frank[2]: {'quotas': {}}}})


# ---------------------------------------------------------- send limit ----

def send_limit_checks(admin, users):
    """The daily sending limit from outside, with an account made for it
    (so nothing sent in other sections counts): its own limit of 3
    recipients a day; 3 sent over submission, the 4th refused whole
    (550 5.4.5), then refused over JMAP too (overQuota). The account is
    removed after. It writes only to erin, frank and gina: the ActiveSync
    replays after the bed count what ann's and bob's mailboxes hold."""
    who = [users[n][0] for n in ('erin', 'frank')]
    domains = {d['name']: d['id'] for d in registry(admin, 'x:Domain/get', {'ids': None})[1]['list']}
    secret = 'hearth-' + secrets.token_urlsafe(18)
    r = registry(admin, 'x:Account/set', {'create': {'n': {
        '@type': 'User', 'name': 'hal', 'domainId': domains['alpha.test'], 'description': 'Hal Test',
        'quotas': {'maxDailyRecipients': 3}}}})
    hearth_passwords({'hal@alpha.test': {secret: 'hal@alpha.test'}})
    made = r[1].get('created', {}).get('n')
    check(bool(made), 'send limit: an account with its own limit of 3 a day made', json.dumps(r)[:300])
    if not made:
        return
    hal = ('hal@alpha.test', secret, made['id'])
    r = registry(admin, 'x:Email/get', {'ids': ['singleton'], 'properties': ['maxDailyRecipients']})
    default = (r[1].get('list') or [{}])[0].get('maxDailyRecipients')
    check(default == 500, 'send limit: the server default is 500 recipients a day', json.dumps(r)[:300])

    def send(to, subject):
        try:
            with smtplib.SMTP(HOST, PORTS['submission'], timeout=60) as s:
                s.starttls(context=tls())
                s.login(*hal[:2])
                s.send_message(message(hal[0], ', '.join(to), subject), to_addrs=to)
            return None
        except smtplib.SMTPDataError as err:
            return f'{err.smtp_code} {err.smtp_error.decode(errors="replace")}'
        except smtplib.SMTPException as err:
            return repr(err)

    first = send(who + [users['gina'][0]], f'Limit three {secrets.token_hex(4)}')
    refused = send([who[0]], f'Limit four {secrets.token_hex(4)}')
    check(first is None and refused and refused.startswith('550 5.4.5 Daily sending limit reached ('),
          'send limit: 3 recipients sent over submission, the 4th refused with 550 5.4.5',
          f'first: {first}; then: {refused}')
    acct = account_id(hal[:2])
    r = jmap(hal[:2], [
        ['Identity/get', {'accountId': acct}, 'i'],
        ['Mailbox/get', {'accountId': acct, 'properties': ['role']}, 'm']])
    identities = r[0][1].get('list') or []
    if identities:
        identity = identities[0]['id']
    else:
        made = jmap(hal[:2], [['Identity/set', {'accountId': acct, 'create': {'i': {
            'name': 'Hal Test', 'email': hal[0]}}}, 'i']])
        identity = made[0][1]['created']['i']['id']
    drafts = next(m['id'] for m in r[1][1]['list'] if m.get('role') == 'drafts')
    r = jmap(hal[:2], [
        ['Email/set', {'accountId': acct, 'create': {'e': {
            'mailboxIds': {drafts: True}, 'from': [{'email': hal[0]}], 'to': [{'email': who[0]}],
            'subject': 'Limit over JMAP', 'bodyValues': {'b': {'value': 'Hello'}},
            'textBody': [{'partId': 'b', 'type': 'text/plain'}]}}}, '0'],
        ['EmailSubmission/set', {'accountId': acct, 'create': {'s': {
            'emailId': '#e', 'identityId': identity,
            'envelope': {'mailFrom': {'email': hal[0]}, 'rcptTo': [{'email': who[0]}]}}}}, '1']])
    error = (r[1][1].get('notCreated') or {}).get('s', {})
    check(error.get('type') == 'overQuota' and 'Daily sending limit reached' in error.get('description', ''),
          'send limit: over JMAP the submission is refused as overQuota', json.dumps(r[1])[:300])
    r = registry(admin, 'x:Account/set', {'destroy': [hal[2]]})
    check(hal[2] in (r[1].get('destroyed') or []), 'send limit: the account removed', json.dumps(r)[:300])


# -------------------------------------------------------------- search ----

def search_checks(users):
    gina = users['gina']
    word = 'zephyrquokka' + secrets.token_hex(2)
    with imap(gina[:2]) as m:
        m.create('Load')
        t0 = time.time()
        for i in range(2000):
            body = f'Routine report number {i}.' + (f' The {word} figures are in.' if i == 1234 else '')
            m.append('Load', None, None, (f'From: r{i}@example.net\r\nTo: {gina[0]}\r\n'
                                          f'Subject: report {i}\r\nMessage-ID: <r{i}@example.net>\r\n\r\n'
                                          f'{body}\r\n').encode())
        note(f'2,000 IMAP APPENDs took {time.time() - t0:.1f} s')

    def imap_hits():
        with imap(gina[:2]) as m:
            m.select('Load', readonly=True)
            t0 = time.perf_counter()
            _, data = m.search(None, 'BODY', word)
            return data[0].split(), (time.perf_counter() - t0) * 1000
    hits, ms = wait_for(lambda: (lambda h: h if h[0] else None)(imap_hits()), 60) or ([], 0)
    check(len(hits) == 1, 'search: IMAP SEARCH BODY finds the one message among 2,000', hits)
    note(f'IMAP SEARCH BODY: {ms:.0f} ms')
    acct = account_id(gina[:2])
    t0 = time.perf_counter()
    r = jmap(gina[:2], [['Email/query', {'accountId': acct, 'filter': {'text': word}}, 'q']])
    ms = (time.perf_counter() - t0) * 1000
    check(len(r[0][1].get('ids', [])) == 1, 'search: JMAP Email/query text finds it', json.dumps(r[0])[:200])
    note(f'JMAP text search: {ms:.0f} ms')
    with imap(gina[:2]) as m:
        m.select('Load', readonly=True)
        _, data = m.search(None, 'SUBJECT', '"report 1999"')
    check(len(data[0].split()) == 1, 'search: IMAP SEARCH SUBJECT', data)


# ---------------------------------------------------------------- push ----

def websocket_checks(users):
    erin = users['erin']
    auth = 'Basic ' + base64.b64encode(f'{erin[0]}:{erin[1]}'.encode()).decode()

    async def run():
        async with websockets.connect('ws://127.0.0.1:28080/jmap/ws', subprotocols=['jmap'],
                                      additional_headers={'Authorization': auth}) as ws:
            await ws.send(json.dumps({'@type': 'WebSocketPushEnable', 'dataTypes': None}))
            await asyncio.sleep(1)
            await asyncio.get_running_loop().run_in_executor(
                None, submit, users['gina'][:2], message(users['gina'][0], erin[0], 'WebSocket push'))
            while True:
                frame = json.loads(await asyncio.wait_for(ws.recv(), 30))
                if frame.get('@type') == 'StateChange' and 'Email' in json.dumps(frame):
                    return frame
    try:
        frame = asyncio.run(run())
    except Exception as err:
        frame = None
        note(f'websocket: {err!r}')
    check(frame, 'push: JMAP WebSocket reports the delivery (StateChange for Email)')


# ------------------------------------------------------- app passwords ----

def app_password_checks(admin, users):
    """Every sign-in goes through Hearth: the server makes no app passwords
    of its own, and a password stored on the account opens nothing."""
    erin = users['erin']
    r = registry(admin, 'x:AppPassword/set', {'create': {'p': {'description': 'Phone'}}})
    check(r[0] == 'error' or not (r[1].get('created') or {}).get('p'),
          'app passwords: the server makes none (x:AppPassword is gone)', json.dumps(r)[:300])
    # A password an administrator stores on the account: kept, never read
    stored = 'stored-' + secrets.token_urlsafe(18)
    r = registry(admin, 'x:Account/set', {'update': {erin[2]: {
        'credentials': {'0': {'@type': 'Password', 'secret': stored}}}}})
    if erin[2] in (r[1].get('updated') or {}):
        err = imap_error((erin[0], stored))
        check(err and 'AUTHENTICATIONFAILED' in err,
              "app passwords: a password stored on the account is refused (Hearth doesn't know it)", err)
    else:
        note(f'a password could not be stored on the account: {json.dumps(r)[:200]}')
    err = imap_error(erin[:2])
    check(err is None, 'app passwords: the Hearth app password still signs in', err)


# ------------------------------------------------------------ discovery ----

def discovery_checks(users):
    erin = users['erin']
    status, body = http('GET', f'/mail/config-v1.1.xml?emailaddress={erin[0]}')
    check(status == 200 and b'<incomingServer type="imap">' in body and b'mail.alpha.test' in body,
          'discovery: Thunderbird autoconfig (/mail/config-v1.1.xml)', f'{status} {body[:200]!r}')
    status, body = http('GET', f'/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress={erin[0]}')
    check(status == 200 and b'imap' in body, 'discovery: /.well-known/autoconfig', status)
    pox = ('<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="http://schemas.microsoft.com/'
           'exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>'
           f'{erin[0]}</EMailAddress><AcceptableResponseSchema>http://schemas.microsoft.com/exchange/'
           'autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema></Request></Autodiscover>')
    status, body = http('POST', '/autodiscover/autodiscover.xml', raw=pox.encode(),
                        headers={'Content-Type': 'text/xml'})
    check(status == 200 and b'IMAP' in body and b'SMTP' in body, 'discovery: Outlook POX Autodiscover',
          f'{status} {body[:200]!r}')


# ------------------------------------------------------------- sessions ----

SESSIONS_AT_ONCE = 40


def ehlo_quit(port):
    """One SMTP session to EHLO and QUIT; None, or what went wrong."""
    try:
        with smtplib.SMTP(HOST, PORTS[port], timeout=60) as s:
            code, _ = s.ehlo('client.example.net')
            if code != 250:
                return f'EHLO {code}'
        return None
    except (OSError, smtplib.SMTPException) as err:
        return repr(err)[:200]


def session_checks(admin):
    throttles = registry(admin, 'x:MtaInboundThrottle/get', {'ids': None})[1]['list']
    check(not throttles, 'sessions: no inbound throttle ships', throttles)
    for port in ('smtp', 'submission'):
        started = time.monotonic()
        with ThreadPoolExecutor(max_workers=SESSIONS_AT_ONCE) as pool:
            failures = [f for f in pool.map(lambda _: ehlo_quit(port), range(SESSIONS_AT_ONCE)) if f]
        took = time.monotonic() - started
        check(not failures,
              f'sessions: {SESSIONS_AT_ONCE} SMTP sessions at once from one address all accepted '
              f'on {port} ({took:.2f} s)',
              f'{len(failures)} refused: {failures[:3]}')


def main():
    admin = admin_creds()
    _, users = setup(admin)
    with open(f'{DIR}/e2e-users.json', 'w') as f:
        os.chmod(f'{DIR}/e2e-users.json', 0o600)
        json.dump(users, f)
    sections = [
        ('outbound', lambda: outbound_checks(admin, users)),
        ('inbound', lambda: inbound_checks(users)),
        ('contacts', lambda: contacts_checks(users)),
        ('vacation', lambda: vacation_checks(users)),
        ('app passwords', lambda: app_password_checks(admin, users)),
        ('hearth passwords', lambda: hearth_password_checks(users)),
        ('discovery', lambda: discovery_checks(users)),
        ('sessions', lambda: session_checks(admin)),
        ('push', lambda: websocket_checks(users)),
        ('search', lambda: search_checks(users)),
        ('big', lambda: big_checks(users)),
        ('quota', lambda: quota_checks(admin, users)),
        ('send-limit', lambda: send_limit_checks(admin, users)),
    ]
    only = set(sys.argv[1:])
    for name, run in sections:
        if only and name not in only:
            continue
        print(f'-- {name}', flush=True)
        try:
            run()
        except Exception as err:
            check(False, f'{name}: the section ran to the end', repr(err)[:400])
    tls_invalid_certs(admin, False)
    passed = sum(results)
    print(f'\n{passed} of {len(results)} checks passed')
    sys.exit(0 if passed == len(results) else 1)


if __name__ == '__main__':
    main()

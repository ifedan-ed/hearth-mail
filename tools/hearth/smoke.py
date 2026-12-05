#!/usr/bin/env python3
"""End-to-end check of a throwaway Hearth Mail instance.

Run after `tools/hearth/throwaway.sh up IMAGE`. Sets the instance up through
its own API (bootstrap into Postgres, two domains, four users), then uses it
the way mail clients do and prints one line per check:

  SMTP in (port 25) across both domains, submission on 465 and 587 with
  sign-in, IMAP as Thunderbird uses it (STARTTLS and TLS, CAPABILITY, ID,
  LIST, SELECT, FETCH, APPEND to Sent, MOVE, IDLE seeing new mail), POP3,
  ManageSieve and a Sieve rule filing mail, the spam filter sending GTUBE to
  Junk, JMAP mail (session, query, get, set, EmailSubmission) and JMAP push
  (an EventSource reporting a delivery), the management API the console
  uses, the console itself and its own sign-in (the server signing its
  administrator in with a password, as a server without Hearth does), and
  that calendars, contacts and files are gone.

Exit status 0 when every check passed. Throwaway passwords are made here
and printed nowhere.
"""
import base64
import gzip
import hashlib
import imaplib
import json
import os
import poplib
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

DIR = os.environ.get('HM_PROOF_DIR', '/srv/hearth-mail-proof')
# The instance's containers and its Postgres host as the server sees it:
# throwaway.sh's by default, or the compose example's (deploy/compose).
SERVER = os.environ.get('HM_PROOF_SERVER', 'hmproof-server')
PG_HOST = os.environ.get('HM_PROOF_PG_HOST', 'hmproof-pg')
# HM_PROOF_DNS=1: also check DNSSEC and DANE through the server's resolver
# (needs the internet: it asks the posteo.de MX for its TLSA records).
CHECK_DNS = os.environ.get('HM_PROOF_DNS') == '1'
HTTP = 'http://127.0.0.1:28080'
CONSOLE = 'http://127.0.0.1:28081'
HOST = '127.0.0.1'
PORTS = dict(smtp=22525, submissions=22465, submission=22587, imap=22143, imaps=22993,
             pop3s=22995, sieve=24190)
DOMAINS = ('alpha.test', 'beta.test')
USERS = {'alice': 'alpha.test', 'bob': 'alpha.test', 'carol': 'beta.test', 'dave': 'beta.test'}
JMAP_USING = ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail',
              'urn:ietf:params:jmap:submission']

results = []


def check(ok, what, detail=''):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {what}{('  -- ' + detail) if detail and not ok else ''}")
    return ok


def tls():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http(method, path, body=None, auth=None, headers=None, base=HTTP):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    if body is not None:
        req.add_header('Content-Type', 'application/json')
    if auth:
        req.add_header('Authorization', 'Basic ' + base64.b64encode(f'{auth[0]}:{auth[1]}'.encode()).decode())
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def jmap(auth, calls, using=JMAP_USING):
    status, body = http('POST', '/jmap/', {'using': using, 'methodCalls': calls}, auth)
    if status != 200:
        raise RuntimeError(f'JMAP {status}: {body[:300]!r}')
    return json.loads(body)['methodResponses']


def one(auth, method, args, using=JMAP_USING + ['urn:inbuxa:jmap:registry']):
    return jmap(auth, [[method, args, '0']], using)[0]


def wait_http(seconds=180):
    for _ in range(seconds):
        try:
            urllib.request.urlopen(HTTP + '/healthz/live', timeout=2)
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(1)
    return False


def docker(*args):
    return subprocess.run(['docker', *args], capture_output=True, text=True)


# --------------------------------------------------------------- setup ----

def recovery_admin():
    """The bootstrap administrator: from the file throwaway.sh makes, or
    the one-time password a server without one prints at its first start."""
    path = f'{DIR}/recovery-admin'
    if os.path.exists(path):
        return open(path).read().strip().split(':', 1)
    for line in docker('logs', SERVER).stderr.splitlines():
        if line.strip().startswith('password:'):
            return ['admin', line.split(':', 1)[1].strip()]
    sys.exit('no recovery administrator found')


def setup():
    if not wait_http():
        sys.exit('server did not answer:\n' + docker('logs', '--tail', '40', SERVER).stderr)
    recovery = recovery_admin()
    pg_secret = open(os.environ.get('HM_PROOF_PG_SECRET', f'{DIR}/pg-password')).read().strip()
    got = one(recovery, 'x:Bootstrap/get', {'ids': None})
    sid = got[1]['list'][0]['id']
    res = one(recovery, 'x:Bootstrap/set', {'update': {sid: {
        'serverHostname': 'mail.alpha.test', 'defaultDomain': 'alpha.test',
        'requestTlsCertificate': False, 'generateDkimKeys': True,
        'dataStore': {'@type': 'PostgreSql', 'host': PG_HOST, 'port': 5432,
                      'database': 'inbuxa', 'authUsername': 'inbuxa',
                      'authSecret': {'@type': 'Value', 'secret': pg_secret}},
        'tracer': {'@type': 'Stdout', 'level': 'info', 'ansi': False},
    }}})
    upd = res[1].get('updated', {}).get(sid)
    if not upd:
        sys.exit('bootstrap failed: ' + json.dumps(res)[:500])
    admin = (upd['username'], upd['secret'])
    check(True, 'bootstrap into Postgres (the live store type)')
    docker('restart', SERVER)
    if not wait_http():
        sys.exit('server did not come back after bootstrap')
    time.sleep(3)

    def create(kind, obj):
        r = one(admin, f'x:{kind}/set', {'create': {'n': obj}})
        made = r[1].get('created', {}).get('n')
        if not made:
            sys.exit(f'create {kind} failed: {json.dumps(r)[:400]}')
        return made['id']

    domains = {}
    for d in one(admin, 'x:Domain/get', {'ids': None})[1]['list']:
        domains[d['name']] = d['id']
    if 'beta.test' not in domains:
        domains['beta.test'] = create('Domain', {
            'name': 'beta.test', 'certificateManagement': {'@type': 'Manual'},
            'dnsManagement': {'@type': 'Manual'}})
    check(set(DOMAINS) <= set(domains), 'two domains', str(domains))
    users = {}
    for name, domain in USERS.items():
        secret = secrets.token_urlsafe(18)
        create('Account', {'@type': 'User', 'name': name, 'domainId': domains[domain],
                           'description': f'{name.title()} Test',
                           'credentials': {'0': {'@type': 'Password', 'secret': secret}}})
        users[name] = (f'{name}@{domain}', secret)
    check(len(users) == 4, 'four users across both domains')
    # The bootstrap opens 25, 465, 993, 995 and 4190; the live server also
    # has submission with STARTTLS on 587 and IMAP with STARTTLS on 143,
    # which Thunderbird and phones offer first. Added as an operator would.
    for name, port, protocol in (('submission', 587, 'smtp'), ('imap', 143, 'imap')):
        create('NetworkListener', {'name': name, 'bind': {f'[::]:{port}': True},
                                   'protocol': protocol, 'tlsImplicit': False})
    docker('restart', SERVER)
    if not wait_http():
        sys.exit('server did not come back after adding listeners')
    time.sleep(3)
    return admin, users


# -------------------------------------------------------------- checks ----

def message(frm, to, subject, body='Hello from the throwaway test.'):
    msg = EmailMessage()
    msg['From'], msg['To'], msg['Subject'] = frm, to, subject
    msg['Message-ID'] = f'<{secrets.token_hex(8)}@test.example>'
    msg.set_content(body)
    return msg


def smtp_checks(users):
    with smtplib.SMTP(HOST, PORTS['smtp'], timeout=30) as s:
        s.ehlo('outside.example')
        s.send_message(message('someone@outside.example', users['alice'][0], 'Inbound to alpha'))
        s.send_message(message('someone@outside.example', users['carol'][0], 'Inbound to beta'))
    check(True, 'SMTP in on 25: accepted for alice@alpha.test and carol@beta.test')
    with smtplib.SMTP(HOST, PORTS['smtp'], timeout=30) as s:
        try:
            s.send_message(message('someone@outside.example', 'nobody@alpha.test', 'x'))
            check(False, 'SMTP in refuses an unknown recipient')
        except smtplib.SMTPRecipientsRefused:
            check(True, 'SMTP in refuses an unknown recipient')
    with smtplib.SMTP_SSL(HOST, PORTS['submissions'], context=tls(), timeout=30) as s:
        s.login(*users['alice'])
        s.send_message(message(users['alice'][0], users['carol'][0], 'Alice to Carol over 465'))
    check(True, 'submission on 465 (TLS) with sign-in: alpha -> beta')
    with smtplib.SMTP(HOST, PORTS['submission'], timeout=30) as s:
        s.starttls(context=tls())
        s.login(*users['dave'])
        s.send_message(message(users['dave'][0], users['bob'][0], 'Dave to Bob over 587'))
    check(True, 'submission on 587 (STARTTLS) with sign-in: beta -> alpha')
    with smtplib.SMTP(HOST, PORTS['submission'], timeout=30) as s:
        s.starttls(context=tls())
        try:
            s.login(users['dave'][0], 'wrong password')
            check(False, 'submission refuses a wrong password')
        except smtplib.SMTPAuthenticationError:
            check(True, 'submission refuses a wrong password')


def submit(sender, to, subject, body='Hello from the throwaway test.'):
    """Sends as a signed-in user over 465: mail between the instance's own
    people, which the spam filter treats as ham (mail from outside.example
    has no SPF, DMARC or reverse DNS in this sandbox, so it scores as
    spam and goes to Junk, as it should)."""
    with smtplib.SMTP_SSL(HOST, PORTS['submissions'], context=tls(), timeout=30) as s:
        s.login(*sender)
        s.send_message(message(sender[0], to, subject, body))


def wait_for(fn, seconds=30):
    for _ in range(seconds * 2):
        value = fn()
        if value:
            return value
        time.sleep(0.5)
    return fn()


def imap_count(user, mailbox='INBOX'):
    with imaplib.IMAP4_SSL(HOST, PORTS['imaps'], ssl_context=tls()) as m:
        m.login(*user)
        typ, data = m.select(f'"{mailbox}"', readonly=True)
        return int(data[0]) if typ == 'OK' else -1


def imap_checks(users):
    carol = users['carol']
    # Thunderbird's opening: STARTTLS on 143, CAPABILITY, ID, AUTHENTICATE PLAIN
    m = imaplib.IMAP4(HOST, PORTS['imap'])
    m.starttls(ssl_context=tls())
    caps = m.capabilities
    m.authenticate('PLAIN', lambda _: f'\0{carol[0]}\0{carol[1]}'.encode())
    typ, data = m.capability()
    caps = data[0].decode().split()
    check('IDLE' in caps and 'MOVE' in caps and 'UIDPLUS' in caps and 'CONDSTORE' in caps,
          'IMAP STARTTLS on 143, AUTHENTICATE PLAIN; IDLE, MOVE, UIDPLUS, CONDSTORE offered',
          str(caps))
    typ, data = m.xatom('ID', '("name" "Thunderbird" "version" "140.0")')
    check(typ == 'OK', 'IMAP ID (as Thunderbird sends it)')
    typ, boxes = m.list()
    names = b' '.join(boxes)
    check(typ == 'OK' and b'Sent' in names and b'Junk' in names and b'Trash' in names,
          'IMAP LIST shows the special folders')
    got = wait_for(lambda: imap_count(carol) >= 1 and imap_count(carol, 'Junk Mail') >= 1)
    check(got, 'IMAP: carol has the submitted message in INBOX and the outside one in Junk',
          f'INBOX {imap_count(carol)}, Junk {imap_count(carol, "Junk Mail")}')
    m.select('INBOX')
    typ, data = m.uid('SEARCH', None, 'ALL')
    uids = data[0].split()
    typ, data = m.uid('FETCH', uids[-1], '(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])')
    check(typ == 'OK' and b'Subject:' in data[0][1], 'IMAP UID FETCH of headers')
    sent = next(b.decode().rsplit(' "/" ', 1)[1].strip('"') for b in boxes if b'\\Sent' in b)
    msg = message(carol[0], users['alice'][0], 'Copy kept by the client')
    typ, _ = m.append(f'"{sent}"', '(\\Seen)', imaplib.Time2Internaldate(time.time()), msg.as_bytes())
    check(typ == 'OK' and imap_count(carol, sent) == 1, f'IMAP APPEND to the \\Sent folder ({sent})')
    m.create('Archive')
    typ, _ = m.uid('MOVE', uids[0], 'Archive')
    check(typ == 'OK' and imap_count(carol, 'Archive') == 1, 'IMAP MOVE to a new folder')
    # IDLE: a new delivery shows up as EXISTS without polling
    m.select('INBOX')
    tag = m._new_tag()
    m.send(tag + b' IDLE\r\n')
    m.readline()  # + idling
    seen = {}

    def deliver():
        time.sleep(2)
        submit(users['alice'], carol[0], 'Arrives during IDLE')
    threading.Thread(target=deliver).start()
    m.sock.settimeout(30)
    try:
        while True:
            line = m.readline()
            if b'EXISTS' in line:
                seen['exists'] = line
                break
    except socket.timeout:
        pass
    m.send(b'DONE\r\n')
    m.readline()
    check('exists' in seen, 'IMAP IDLE reports new mail (EXISTS) as it arrives')
    m.logout()
    with imaplib.IMAP4_SSL(HOST, PORTS['imaps'], ssl_context=tls()) as m2:
        try:
            m2.login(carol[0], 'wrong')
            check(False, 'IMAP refuses a wrong password')
        except imaplib.IMAP4.error:
            check(True, 'IMAP refuses a wrong password')


def pop3_checks(users):
    p = poplib.POP3_SSL(HOST, PORTS['pop3s'], context=tls())
    p.user(users['bob'][0])
    p.pass_(users['bob'][1])
    count, _ = p.stat()
    p.quit()
    check(count >= 1, 'POP3 over TLS: sign-in and STAT', f'{count} messages')


def sieve_checks(users):
    bob = users['bob']
    script = ('require ["fileinto", "mailbox", "imap4flags"];\r\n'
              'if header :contains "subject" "[list]" {\r\n'
              '  addflag "$list"; fileinto :create "Lists";\r\n}\r\n')
    raw = socket.create_connection((HOST, PORTS['sieve']), timeout=30)

    def read_until_ok(f):
        lines = []
        while True:
            line = f.readline()
            lines.append(line)
            if line.startswith((b'OK', b'NO', b'BYE')):
                return lines

    f = raw.makefile('rb')
    banner = read_until_ok(f)
    has_starttls = any(b'STARTTLS' in l for l in banner)
    raw.sendall(b'STARTTLS\r\n')
    read_until_ok(f)
    s = tls().wrap_socket(raw, server_hostname='mail.alpha.test')
    f = s.makefile('rb')
    read_until_ok(f)  # capabilities again after TLS
    auth = base64.b64encode(f'\0{bob[0]}\0{bob[1]}'.encode()).decode()
    s.sendall(f'AUTHENTICATE "PLAIN" "{auth}"\r\n'.encode())
    ok_auth = read_until_ok(f)[-1].startswith(b'OK')
    body = script.encode()
    s.sendall(b'PUTSCRIPT "lists" {%d+}\r\n' % len(body) + body + b'\r\n')
    ok_put = read_until_ok(f)[-1].startswith(b'OK')
    s.sendall(b'SETACTIVE "lists"\r\n')
    ok_active = read_until_ok(f)[-1].startswith(b'OK')
    s.sendall(b'LISTSCRIPTS\r\n')
    listing = b''.join(read_until_ok(f))
    s.sendall(b'LOGOUT\r\n')
    s.close()
    check(has_starttls and ok_auth and ok_put and ok_active and b'"lists" ACTIVE' in listing,
          'ManageSieve: STARTTLS, AUTHENTICATE, PUTSCRIPT, SETACTIVE')
    submit(users['dave'], bob[0], '[list] Weekly digest')
    filed = wait_for(lambda: imap_count(bob, 'Lists') == 1)
    check(filed, 'Sieve rule files matching mail into a new folder (fileinto :create)')


def spam_checks(users):
    bob = users['bob']
    gtube = 'XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
    # The filter scores the pattern (GTUBE_TEST) only as the whole Subject;
    # in the body it proved nothing (that mail went to Junk on its sender)
    with smtplib.SMTP(HOST, PORTS['smtp'], timeout=30) as s:
        s.send_message(message('spammer@outside.example', bob[0], gtube, 'Buy now'))
    junk = wait_for(lambda: imap_count(bob, 'Junk Mail') >= 1)
    status = b''
    if junk:
        with imaplib.IMAP4_SSL(HOST, PORTS['imaps'], ssl_context=tls()) as m:
            m.login(*bob)
            m.select('"Junk Mail"', readonly=True)
            _, data = m.fetch(b'1', '(BODY.PEEK[HEADER.FIELDS (X-SPAM-STATUS)])')
            status = data[0][1]
    check(junk and b'Yes' in status, 'spam filter: GTUBE goes to Junk with X-Spam-Status: Yes',
          status.decode(errors='replace').strip())


def jmap_checks(users):
    alice = users['alice']
    status, body = http('GET', '/jmap/session', auth=alice)
    session = json.loads(body)
    caps = set(session.get('capabilities', {}))
    check(status == 200 and 'urn:ietf:params:jmap:mail' in caps, 'JMAP session')
    gone = {c for c in caps if any(w in c for w in ('calendars', 'contacts', 'filenode',
                                                    'availability'))}
    check(not gone, 'JMAP session offers no calendars, contacts or files', str(gone))
    account = session['primaryAccounts']['urn:ietf:params:jmap:mail']
    r = jmap(alice, [['Email/query', {'accountId': account, 'sort': [{'property': 'receivedAt',
                                                                      'isAscending': False}]}, 'q'],
                     ['Email/get', {'accountId': account, '#ids': {'resultOf': 'q',
                      'name': 'Email/query', 'path': '/ids'}, 'properties': ['subject', 'keywords']}, 'g']])
    subjects = [e['subject'] for e in r[1][1]['list']]
    check('Inbound to alpha' in subjects, 'JMAP Email/query and Email/get', str(subjects))
    first = r[1][1]['list'][0]['id']
    r = jmap(alice, [['Email/set', {'accountId': account,
                                    'update': {first: {'keywords/$flagged': True}}}, 's']])
    check(first in (r[0][1].get('updated') or {}), 'JMAP Email/set (flag a message)')

    # Push: an EventSource stays open and reports the next delivery
    events = []

    def listen():
        req = urllib.request.Request(HTTP + '/jmap/eventsource/?types=*&closeafter=state&ping=0')
        req.add_header('Authorization', 'Basic ' + base64.b64encode(f'{alice[0]}:{alice[1]}'.encode()).decode())
        req.add_header('Accept', 'text/event-stream')
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                for line in resp:
                    events.append(line)
                    if line.startswith(b'data:') and b'Email' in line:
                        return
        except Exception as err:
            events.append(repr(err).encode())
    t = threading.Thread(target=listen)
    t.start()
    time.sleep(2)
    submit(users['carol'], alice[0], 'For the push test')
    t.join(30)
    check(any(l.startswith(b'data:') and b'Email' in l for l in events),
          'JMAP push: EventSource reports the delivery (StateChange for Email)',
          b''.join(events)[:200].decode(errors='replace'))

    # Sending over JMAP
    ident = jmap(alice, [['Identity/get', {'accountId': account}, 'i']])[0][1]['list'][0]['id']
    drafts = [b for b in jmap(alice, [['Mailbox/get', {'accountId': account}, 'm']])[0][1]['list']]
    drafts_id = next(b['id'] for b in drafts if b.get('role') == 'drafts')
    r = jmap(alice, [
        ['Email/set', {'accountId': account, 'create': {'d': {
            'mailboxIds': {drafts_id: True}, 'keywords': {'$draft': True},
            'from': [{'email': alice[0]}], 'to': [{'email': users['dave'][0]}],
            'subject': 'Sent over JMAP', 'textBody': [{'partId': '1', 'type': 'text/plain'}],
            'bodyValues': {'1': {'value': 'Hello Dave'}}}}}, 'e'],
        ['EmailSubmission/set', {'accountId': account, 'create': {'s': {
            'identityId': ident, 'emailId': '#d'}}}, 'sub']],
        JMAP_USING)
    check(r[1][1].get('created', {}).get('s'), 'JMAP EmailSubmission sends a message',
          json.dumps(r[1])[:300])
    check(wait_for(lambda: imap_count(users['dave']) >= 1), 'the JMAP-sent message reaches dave@beta.test')

    # A client that lists the removed capabilities still gets its mail
    # calls answered; a calendar method itself is unknown
    status, body = http('POST', '/jmap/', {'using': JMAP_USING + ['urn:ietf:params:jmap:calendars',
                                                                 'urn:ietf:params:jmap:contacts'],
                                           'methodCalls': [['Mailbox/get', {'accountId': account}, 'm'],
                                                           ['Calendar/get', {'accountId': account}, 'c']]},
                        alice)
    answers = json.loads(body).get('methodResponses', []) if status == 200 else []
    check(len(answers) == 2 and answers[0][0] == 'Mailbox/get' and answers[1][0] == 'error'
          and answers[1][1].get('type') == 'unknownMethod',
          'JMAP: listing calendars/contacts in "using" still works for mail; Calendar/get is unknownMethod',
          f'{status} {body[:200]!r}')


def dns_checks(admin):
    """DNSSEC and DANE through the server's own resolver: no "cannot
    validate DNSSEC" at start, and the console's delivery test finds and
    verifies posteo.de's TLSA records (its zone is signed)."""
    logs = docker('logs', SERVER).stderr
    check('cannot validate DNSSEC' not in logs and 'DANE has been disabled' not in logs,
          "the server's resolver validates DNSSEC (DANE stays on)")
    req = urllib.request.Request(HTTP + '/api/live/delivery/posteo.de?timeout=20')
    req.add_header('Authorization', 'Basic ' + base64.b64encode(f'{admin[0]}:{admin[1]}'.encode()).decode())
    events = b''
    try:
        with urllib.request.urlopen(req, timeout=40) as resp:
            for line in resp:
                events += line
                if b'"type":"completed"' in line or len(events) > 200000:
                    break
    except Exception as err:
        events += repr(err).encode()
    text = events.decode(errors='replace')
    check('"tlsaLookupSuccess"' in text and '"daneVerifySuccess"' in text,
          'delivery test to posteo.de: TLSA found and DANE verified', text[-600:])


def itip_checks(users):
    """The $itip keyword: a delivered invitation carries it, plain mail
    doesn't, IMAP and JMAP both find it, and a keyword search over a few
    thousand messages stays cheap (docs/integration.md, "The $itip
    keyword")."""
    alice, carol = users['alice'], users['carol']
    invite = EmailMessage()
    invite['From'], invite['To'], invite['Subject'] = carol[0], alice[0], 'Invitation: planning'
    invite['Message-ID'] = f'<{secrets.token_hex(8)}@test.example>'
    invite.set_content('You are invited.')
    invite.add_attachment(
        'BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n'
        'BEGIN:VEVENT\r\nUID:planning-1@test.example\r\nDTSTAMP:20261123T100000Z\r\n'
        'DTSTART:20261201T100000Z\r\nDTEND:20261201T110000Z\r\nSUMMARY:Planning\r\n'
        f'ORGANIZER:mailto:{carol[0]}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:{alice[0]}\r\n'
        'END:VEVENT\r\nEND:VCALENDAR\r\n',
        subtype='calendar', params={'method': 'REQUEST'}, disposition='inline')
    with smtplib.SMTP_SSL(HOST, PORTS['submissions'], context=tls(), timeout=30) as s:
        s.login(*carol)
        s.send_message(invite)
    # A plain .ics without a method is not an invitation
    plain = message(carol[0], alice[0], 'Calendar file, no method')
    plain.add_attachment('BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n', subtype='calendar',
                         filename='event.ics')
    with smtplib.SMTP_SSL(HOST, PORTS['submissions'], context=tls(), timeout=30) as s:
        s.login(*carol)
        s.send_message(plain)

    def search():
        with imaplib.IMAP4_SSL(HOST, PORTS['imaps'], ssl_context=tls()) as m:
            m.login(*alice)
            m.select('INBOX', readonly=True)
            _, data = m.search(None, 'KEYWORD', '$itip')
            hits = data[0].split()
            subjects = []
            for n in hits:
                _, d = m.fetch(n, '(FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])')
                subjects.append(d[0][0].decode() + d[0][1].decode(errors='replace'))
            return hits, subjects
    wait_for(lambda: imap_count(alice) >= 2 and len(search()[0]) >= 1)
    hits, subjects = search()
    check(len(hits) == 1 and 'Invitation: planning' in subjects[0] and '$itip' in subjects[0],
          'an invitation is tagged $itip (IMAP SEARCH KEYWORD, FLAGS); a plain .ics is not',
          str(subjects))

    status, body = http('GET', '/jmap/session', auth=alice)
    account = json.loads(body)['primaryAccounts']['urn:ietf:params:jmap:mail']
    query = [['Email/query', {'accountId': account, 'filter': {'hasKeyword': '$itip'}}, 'q']]
    r = jmap(alice, query)
    check(len(r[0][1]['ids']) == 1, 'JMAP Email/query hasKeyword $itip', str(r[0][1])[:200])

    # Cost: 3,000 more messages (30 of them tagged) in another folder, then
    # the same query, timed
    with imaplib.IMAP4_SSL(HOST, PORTS['imaps'], ssl_context=tls()) as m:
        m.login(*alice)
        m.create('Bulk')
        for i in range(3000):
            flags = '($itip)' if i % 100 == 0 else '()'
            m.append('Bulk', flags, None, (f'From: x{i}@outside.example\r\nTo: {alice[0]}\r\n'
                                           f'Subject: bulk {i}\r\n\r\nBody {i}\r\n').encode())
    timings = []
    for _ in range(7):
        t0 = time.perf_counter()
        r = jmap(alice, query)
        timings.append((time.perf_counter() - t0) * 1000)
    timings.sort()
    n = len(r[0][1]['ids'])
    print(f'      $itip query over 3,002 messages: {n} hits, median {timings[3]:.1f} ms, '
          f'best {timings[0]:.1f} ms (the whole HTTP request)')
    check(n == 31 and timings[3] < 100, 'the $itip search stays cheap (median under 100 ms)',
          f'{n} hits, {timings}')


def removed_checks(users):
    for path in ('/dav/cal/', '/dav/card/', '/dav/file/', '/.well-known/caldav',
                 '/.well-known/carddav', '/calendar/rsvp'):
        status, _ = http('PROPFIND' if path.startswith('/dav') else 'GET', path, auth=users['alice'])
        check(status in (404, 405), f'gone: {path}', str(status))
    status, body = http('GET', '/.well-known/source')
    check(status == 200 and b'github.com/ifedan-ed/hearth-mail' in body,
          '/.well-known/source names this repository', body[:200].decode(errors='replace'))


def admin_checks(admin, users):
    r = one(admin, 'x:Account/query', {})
    check(len(r[1].get('ids', [])) >= 5, 'management API: x:Account/query', str(r[1])[:200])
    r = one(admin, 'x:Domain/get', {'ids': None})
    names = sorted(d['name'] for d in r[1]['list'])
    check(names == sorted(DOMAINS), 'management API: x:Domain/get', str(names))
    r = one(admin, 'x:QueuedMessage/query', {})
    check(r[0] == 'x:QueuedMessage/query', 'management API: the queue')
    status, body = http('GET', '/api/schema', auth=admin)
    if body[:2] == b'\x1f\x8b':  # served with Content-Encoding: gzip
        body = gzip.decompress(body)
    schema = json.loads(body) if status == 200 else {}
    objs = set(schema.get('objects', {}))
    check(status == 200 and 'x:Account' in objs, 'console schema served at /api/schema')
    leftovers = {o for o in objs if any(w in o for w in ('Calendar', 'AddressBook', 'WebDav',
                                                       'FileStorage'))}
    check(not leftovers, 'console schema has no calendar, contact, file or WebDAV objects',
          str(leftovers))
    status, body = http('GET', '/', base=CONSOLE)
    check(status == 200 and b'<html' in body.lower(), 'the admin console is served')


def console_signin_checks(admin):
    """The console's own sign-in (INBUXA_CONSOLE_SIGNIN=own, the default):
    what the server's sign-in page does when the console sends an
    administrator there. The password becomes a code for the console's
    client, the code a token with a refresh token, and the token signs in
    to the management API; a wrong password gets nothing."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    redirect = CONSOLE + '/oauth/callback'

    def sign_in(secret):
        status, body = http('POST', '/api/auth', {
            'type': 'authCode', 'accountName': admin[0], 'accountSecret': secret,
            'clientId': 'inbuxa-admin', 'redirectUri': redirect,
            'codeChallenge': challenge, 'codeChallengeMethod': 'S256'})
        return json.loads(body) if status == 200 else {'status': status}

    refused = sign_in(secrets.token_urlsafe(12))
    check(refused.get('type') == 'failure', "the console's own sign-in refuses a wrong password", str(refused))
    answer = sign_in(admin[1])
    check(answer.get('type') == 'authenticated', "the console's own sign-in takes the administrator's password",
          str(answer.get('type') or answer))
    form = urllib.parse.urlencode({
        'grant_type': 'authorization_code', 'code': answer.get('client_code', ''), 'client_id': 'inbuxa-admin',
        'redirect_uri': redirect, 'code_verifier': verifier}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(HTTP + '/auth/token', data=form), timeout=30) as resp:
            token = json.loads(resp.read())
    except urllib.error.HTTPError as err:
        token = {'error': err.read()[:200].decode(errors='replace')}
    check(token.get('access_token') and token.get('refresh_token'),
          "the console's own sign-in: a token and a refresh token", str(token.get('error')))
    status, body = http('GET', '/jmap/session', headers={'Authorization': f"Bearer {token.get('access_token')}"})
    name = json.loads(body).get('username') if status == 200 else status
    check(name == admin[0], "the console's token is the administrator's", str(name))


def main():
    admin, users = setup()
    smtp_checks(users)
    imap_checks(users)
    pop3_checks(users)
    sieve_checks(users)
    spam_checks(users)
    jmap_checks(users)
    itip_checks(users)
    removed_checks(users)
    admin_checks(admin, users)
    console_signin_checks(admin)
    if CHECK_DNS:
        dns_checks(admin)
    # For the console screenshot (tools/hearth/console-shot.mjs), kept in the
    # proof directory only, which `throwaway.sh down` removes.
    with open(f'{DIR}/admin', 'w') as f:
        os.chmod(f'{DIR}/admin', 0o600)
        f.write(f'{admin[0]}:{admin[1]}')
    passed = sum(results)
    print(f'\n{passed} of {len(results)} checks passed')
    sys.exit(0 if passed == len(results) else 1)


if __name__ == '__main__':
    main()

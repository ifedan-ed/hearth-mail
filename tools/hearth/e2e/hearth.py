#!/usr/bin/env python3
"""A stand-in for Hearth's internal listener for the end-to-end run.

Hearth Mail asks Hearth a few things over a private channel
(docs/integration.md, section 1b: `HEARTH_MAIL_HEARTH_URL` and
`HEARTH_MAIL_HEARTH_KEY_FILE`). This answers them the way Hearth does, from a
small state file the run writes, and records every request, so the run can
see what the mail server asked and decide what it is told:

- `GET /internal/mail/contacts/known?account=<address>&emails=<a>,<b>`
  answers `{"known": [...]}`: the addresses asked about that the state
  file lists for that account.
- `POST /internal/mail/auth` with `{"login", "secret", "protocol",
  "remoteIp"}` answers a mail program's sign-in with a Hearth app
  password: 200 `{"account": "<address>", "scopes": ["mail"]}` when the
  state file lists that secret for that login, 401 `{"error":"invalid"}`
  when it doesn't, and 429 `{"error":"locked"}` with `Retry-After: 2`
  for a login the state file lists as locked.

Every request must carry `Authorization: Bearer <key>`; a missing or wrong
one gets 401 `{"error":"unauthorized"}`, as Hearth answers. Unknown paths
get 404, a wrong method 405.

Files, all in /state (the run's `$HM_PROOF_DIR/hearth`):

- `key`: the key this accepts. Read on every request, so the run can
  change it to see what the mail server does when its key is refused.
- `state.json`: `{"known": {"<account>": ["<address>", ...]},
  "passwords": {"<login>": {"<secret>": "<account>"}},
  "locked": ["<login>", ...]}`. Read on every request.
- `requests.jsonl`: one line per request: the method, path, query, whether
  the key was right, the status answered and the time taken in
  milliseconds; for a sign-in also the login, protocol and client address
  asked about. Never the key, never a secret.

Standard library only, so it runs in the plain python image. It keeps
connections open (HTTP/1.1), as Hearth does, so timings measured against
it include no connection set-up after the first request.
"""
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

STATE = os.environ.get('HEARTH_STANDIN_DIR', '/state')
PORT = int(os.environ.get('HEARTH_STANDIN_PORT', '8081'))
log_lock = threading.Lock()


def read_state():
    try:
        with open(f'{STATE}/state.json') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def read_key():
    try:
        with open(f'{STATE}/key') as f:
            return f.read().strip()
    except OSError:
        return ''


def known(state, query):
    """The addresses of `emails` listed for `account`, lowercased."""
    account = (query.get('account') or [''])[0].lower()
    asked = [e.strip().lower() for e in (query.get('emails') or [''])[0].split(',') if e.strip()]
    if len(asked) > 50:
        return 400, {'error': 'too_many'}
    listed = {a.lower() for a in state.get('known', {}).get(account, [])}
    return 200, {'known': [e for e in asked if e in listed]}


def auth(state, body):
    """Whether the secret is an app password of the login."""
    body = body if isinstance(body, dict) else {}
    login, secret = body.get('login') or '', body.get('secret') or ''
    if not login or not secret or not body.get('protocol'):
        return 400, {'error': 'bad_request'}
    if login in state.get('locked', []):
        return 429, {'error': 'locked'}, {'Retry-After': '2'}
    account = state.get('passwords', {}).get(login, {}).get(secret)
    if account is None:
        return 401, {'error': 'invalid'}
    return 200, {'account': account, 'scopes': ['mail']}


# path -> (method, handler(state, query, body))
ROUTES = {
    '/internal/mail/contacts/known': ('GET', lambda state, query, body: known(state, query)),
    '/internal/mail/auth': ('POST', lambda state, query, body: auth(state, body)),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def answer(self, method):
        started = time.perf_counter()
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        length = int(self.headers.get('Content-Length') or 0)
        raw = self.rfile.read(length) if length else b''
        key = read_key()
        sent = self.headers.get('Authorization', '')
        authorized = bool(key) and hmac.compare_digest(sent.encode(), f'Bearer {key}'.encode())
        headers = {}
        parsed = None
        if not authorized:
            status, body = 401, {'error': 'unauthorized'}
        elif url.path not in ROUTES:
            status, body = 404, {'error': 'not_found'}
        elif ROUTES[url.path][0] != method:
            status, body = 405, {'error': 'method_not_allowed'}
        else:
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = None
            result = ROUTES[url.path][1](read_state(), query, parsed)
            status, body = result[0], result[1]
            headers = result[2] if len(result) > 2 else {}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)
        entry = {
            'method': method, 'path': url.path,
            'query': {k: v[0] for k, v in query.items()},
            'authorized': authorized, 'status': status,
            'ms': round((time.perf_counter() - started) * 1000, 3)}
        if isinstance(parsed, dict):
            # What a sign-in was asked about, without its secret
            entry.update({k: parsed.get(k) for k in ('login', 'protocol', 'remoteIp')})
        line = json.dumps(entry)
        with log_lock:
            with open(f'{STATE}/requests.jsonl', 'a') as f:
                f.write(line + '\n')

    def do_GET(self):
        self.answer('GET')

    def do_POST(self):
        self.answer('POST')


if __name__ == '__main__':
    ThreadingHTTPServer(('0.0.0.0', PORT), Handler).serve_forever()

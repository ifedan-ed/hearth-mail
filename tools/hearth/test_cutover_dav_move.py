#!/usr/bin/env python3
"""Tests of tools/hearth/cutover-dav-move.py against two small DAV servers
in this process: one answers as the live mail server's CardDAV and CalDAV
(collections under /dav/card/<account>/ and /dav/cal/<account>/, members
named without an extension), the other as Hearth's DAV (an address book
and a calendar, PUT honouring If-None-Match). Standard library only:

    python3 -I tools/hearth/test_cutover_dav_move.py
"""
import base64
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cutover-dav-move.py')
ACCOUNT, PASSWORD = 'person@example.org', 'live password'
HEARTH_USER, HEARTH_PASSWORD = 'person', 'hearth app password'
CARD = 'BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{0}\r\nFN:Person {0}\r\nEND:VCARD\r\n'
EVENT = ('BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:{0}\r\nDTSTAMP:20261201T090000Z\r\n'
         'DTSTART:20261210T090000Z\r\nSUMMARY:Event {0}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n')


def multistatus(entries):
    """A 207 body: (href, is_collection, kind) per entry."""
    out = ['<?xml version="1.0"?><D:multistatus xmlns:D="DAV:" xmlns:A="urn:ietf:params:xml:ns:carddav" '
           'xmlns:C="urn:ietf:params:xml:ns:caldav">']
    for href, coll, kind in entries:
        rt = '<D:collection/>' + ({'book': '<A:addressbook/>', 'cal': '<C:calendar/>'}.get(kind, '')) if coll else ''
        out.append(f'<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype>{rt}'
                   '</D:resourcetype></D:prop></D:propstat></D:response>')
    return ''.join(out) + '</D:multistatus>'


class Live(BaseHTTPRequestHandler):
    """The live mail server's DAV: two cards in one book, one event."""
    quoted = urllib.parse.quote(ACCOUNT)
    items = {f'/dav/card/{quoted}/book1/c1': CARD.format('c1'), f'/dav/card/{quoted}/book1/c2': CARD.format('c2'),
             f'/dav/cal/{quoted}/cal1/e1': EVENT.format('e1')}

    def log_message(self, *a):
        pass

    def authorised(self):
        want = 'Basic ' + base64.b64encode(f'{ACCOUNT}:{PASSWORD}'.encode()).decode()
        if self.headers.get('Authorization') != want:
            self.send_response(401); self.end_headers(); return False
        return True

    def answer(self, status, body=b'', ctype='application/xml'):
        self.send_response(status)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PROPFIND(self):
        if not self.authorised():
            return
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        path = self.path
        homes = {f'/dav/card/{self.quoted}/': 'book1', f'/dav/cal/{self.quoted}/': 'cal1'}
        if path in homes:
            body = multistatus([(path, True, ''), (path + homes[path] + '/', True, '')])
        else:
            members = [(h, False, '') for h in self.items if h.startswith(path)]
            body = multistatus([(path, True, '')] + members)
        self.answer(207, body.encode())

    def do_GET(self):
        if not self.authorised():
            return
        data = self.items.get(self.path)
        self.answer(200 if data else 404, (data or '').encode(), 'text/plain')


class Hearth(BaseHTTPRequestHandler):
    """Hearth's DAV: one address book, one calendar; what was put."""
    stored = {}

    def log_message(self, *a):
        pass

    def do_PROPFIND(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        homes = {f'/remote.php/dav/addressbooks/users/{HEARTH_USER}/': ('contacts/', 'book'),
                 f'/remote.php/dav/calendars/{HEARTH_USER}/': ('personal/', 'cal')}
        name, kind = homes[self.path]
        body = multistatus([(self.path, True, ''), (self.path + name, True, kind)]).encode()
        self.send_response(207); self.send_header('Content-Length', str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode()
        if self.headers.get('If-None-Match') == '*' and self.path in self.stored:
            status = 412
        else:
            self.stored[self.path] = data
            status = 201
        self.send_response(status); self.send_header('Content-Length', '0'); self.end_headers()


def serve(handler):
    server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class MoveTest(unittest.TestCase):
    def setUp(self):
        self.live, self.hearth = serve(Live), serve(Hearth)
        Hearth.stored.clear()
        self.dir = tempfile.TemporaryDirectory()
        self.out = os.path.join(self.dir.name, 'out')
        self.pw = os.path.join(self.dir.name, 'pw')
        self.hpw = os.path.join(self.dir.name, 'hpw')
        open(self.pw, 'w').write(PASSWORD)
        open(self.hpw, 'w').write(HEARTH_PASSWORD)

    def tearDown(self):
        for server in (self.live, self.hearth):
            server.shutdown()
            server.server_close()
        self.dir.cleanup()

    def run_script(self, *extra):
        cmd = [sys.executable, '-I', SCRIPT, '--out', self.out, '--live', f'http://127.0.0.1:{self.live.server_port}',
               '--account', ACCOUNT, '--password-file', self.pw, *extra]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def importing(self, *extra):
        return self.run_script('--import', '--hearth', f'http://127.0.0.1:{self.hearth.server_port}',
                               '--hearth-user', HEARTH_USER, '--hearth-password-file', self.hpw, *extra)

    def test_export_keeps_files_and_changes_nothing(self):
        out = self.run_script()
        self.assertIn('2 cards, 1 calendar items', out)
        self.assertEqual(sorted(os.listdir(os.path.join(self.out, 'card', 'book1'))), ['c1.vcf', 'c2.vcf'])
        self.assertEqual(os.listdir(os.path.join(self.out, 'cal', 'cal1')), ['e1.ics'])
        self.assertEqual(Hearth.stored, {})

    def test_import_adds_once(self):
        first = self.importing()
        self.assertIn('card: 2 added', first)
        self.assertIn('cal: 1 added', first)
        self.assertEqual(sorted(Hearth.stored), [
            f'/remote.php/dav/addressbooks/users/{HEARTH_USER}/contacts/c1.vcf',
            f'/remote.php/dav/addressbooks/users/{HEARTH_USER}/contacts/c2.vcf',
            f'/remote.php/dav/calendars/{HEARTH_USER}/personal/e1.ics'])
        self.assertIn('FN:Person c1', Hearth.stored[f'/remote.php/dav/addressbooks/users/{HEARTH_USER}/contacts/c1.vcf'])
        second = self.importing()
        self.assertIn('card: 0 added', second)
        self.assertIn('2 already there', second)

    def test_import_from_saved_files(self):
        self.run_script()
        # The saved copy alone: --from-saved reads no live server.
        out = subprocess.run([sys.executable, '-I', SCRIPT, '--out', self.out, '--from-saved', '--import',
                              '--hearth', f'http://127.0.0.1:{self.hearth.server_port}', '--hearth-user', HEARTH_USER,
                              '--hearth-password-file', self.hpw], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn('card: 2 added', out.stdout)

    def test_wrong_live_password_stops(self):
        open(self.pw, 'w').write('wrong')
        r = subprocess.run([sys.executable, '-I', SCRIPT, '--out', self.out, '--live',
                            f'http://127.0.0.1:{self.live.server_port}', '--account', ACCOUNT, '--password-file', self.pw],
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('401', r.stderr)


if __name__ == '__main__':
    unittest.main()

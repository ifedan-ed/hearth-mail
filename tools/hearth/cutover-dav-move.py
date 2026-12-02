#!/usr/bin/env python3
"""Moves one account's contacts and events out of the live mail server
into Hearth, before the switch to Hearth Mail (docs/cutover.md, "Before
the day", step 1: Hearth Mail has no CalDAV or CardDAV, so what the old
store holds would no longer be reachable).

Reads the account's address books and calendars over CardDAV and CalDAV
on the live server (only read, never changed), writes each card and event
to --out as .vcf and .ics files (the copy kept whatever happens next),
and with --import puts each into the Hearth account's first address book
and first calendar over Hearth's own DAV. A card or event already in
Hearth under the same name is left as it is (If-None-Match: *), so a
second run adds nothing twice. Without --import it only lists and saves.

    tools/hearth/cutover-dav-move.py --account person@example.org \\
        --password-file FILE --out DIR [--from-saved] \\
        [--import --hearth https://hearth.example.org --hearth-user person \\
         --hearth-password-file FILE]

--password-file holds the mail account's password (or an app password of
it); --hearth-password-file an app password of the Hearth account (Hearth,
Settings, Security). Standard library only.
"""
import argparse
import base64
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

PROPFIND = ('<?xml version="1.0"?><propfind xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" '
            'xmlns:A="urn:ietf:params:xml:ns:carddav"><prop><resourcetype/><getetag/></prop></propfind>')


def call(method, url, user, password, body=None, headers=None):
    """One DAV request; (status, body text)."""
    req = urllib.request.Request(url, data=body.encode() if isinstance(body, str) else body, method=method)
    req.add_header('Authorization', 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode())
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')


def listing(base, path, user, password):
    """The members of a collection: [(href, is_collection)]."""
    status, text = call('PROPFIND', base + path, user, password, PROPFIND,
                        {'Depth': '1', 'Content-Type': 'application/xml'})
    if status != 207:
        sys.exit(f'PROPFIND {path}: {status}')
    out = []
    for resp in re.findall(r'<(?:\w+:)?response\b.*?</(?:\w+:)?response>', text, re.S):
        href = urllib.parse.unquote(re.search(r'<(?:\w+:)?href>([^<]*)<', resp).group(1))
        out.append((href, bool(re.search(r'<(?:\w+:)?collection\s*/>', resp))))
    return [(h, c) for h, c in out if h.rstrip('/') != urllib.parse.unquote(path).rstrip('/')]


def export(base, user, password, kind, out):
    """Every card or event of the account (kind: card or cal), saved under
    out/kind/<collection>/; [(file name, data)]."""
    ext = '.vcf' if kind == 'card' else '.ics'
    home = f'/dav/{kind}/{urllib.parse.quote(user)}/'
    items = []
    for coll, is_coll in listing(base, home, user, password):
        if not is_coll:
            continue
        name = coll.rstrip('/').rsplit('/', 1)[-1]
        found = 0
        for href, sub in listing(base, urllib.parse.quote(coll), user, password):
            if sub:
                continue
            status, data = call('GET', base + urllib.parse.quote(href), user, password)
            if status != 200:
                sys.exit(f'GET {href}: {status}')
            # The live server names its resources without an extension.
            fname = href.rsplit('/', 1)[-1]
            if not fname.endswith(ext):
                fname += ext
            os.makedirs(os.path.join(out, kind, name), exist_ok=True)
            with open(os.path.join(out, kind, name, fname), 'w') as f:
                f.write(data)
            items.append((fname, data))
            found += 1
        print(f'{kind} {name}: {found}')
    return items


def saved(out, kind):
    """The cards or events saved by an earlier run under out/kind/."""
    items = []
    base = os.path.join(out, kind)
    for coll in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        for fname in sorted(os.listdir(os.path.join(base, coll))):
            with open(os.path.join(base, coll, fname)) as f:
                items.append((fname, f.read()))
    return items


def first_collection(base, home, user, password, want):
    """The first address book or calendar (want: addressbook or calendar)
    under a Hearth DAV home."""
    status, text = call('PROPFIND', base + home, user, password, PROPFIND,
                        {'Depth': '1', 'Content-Type': 'application/xml'})
    if status != 207:
        sys.exit(f'Hearth PROPFIND {home}: {status}')
    for resp in re.findall(r'<(?:\w+:)?response\b.*?</(?:\w+:)?response>', text, re.S):
        if re.search(rf'<(?:\w+:)?{want}\s*/>', resp):
            return re.search(r'<(?:\w+:)?href>([^<]*)<', resp).group(1)
    sys.exit(f'no {want} under {home}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--live', default='http://127.0.0.1:18080', help="the live mail server's HTTP (default: its health port)")
    ap.add_argument('--account')
    ap.add_argument('--password-file')
    ap.add_argument('--from-saved', action='store_true',
                    help='take the cards and events saved in --out by an earlier run, without reading the live server')
    ap.add_argument('--out', required=True)
    ap.add_argument('--import', dest='do_import', action='store_true')
    ap.add_argument('--hearth')
    ap.add_argument('--hearth-user')
    ap.add_argument('--hearth-password-file')
    a = ap.parse_args()
    if a.from_saved:
        cards, events = saved(a.out, 'card'), saved(a.out, 'cal')
        print(f'{len(cards)} cards, {len(events)} calendar items from {a.out}')
    else:
        if not (a.account and a.password_file):
            sys.exit('--account and --password-file are needed to read the live server')
        password = open(a.password_file).read().strip()
        os.makedirs(a.out, mode=0o700, exist_ok=True)
        cards = export(a.live, a.account, password, 'card', a.out)
        events = export(a.live, a.account, password, 'cal', a.out)
        print(f'{a.account}: {len(cards)} cards, {len(events)} calendar items saved in {a.out}')
    if not a.do_import:
        return
    if not (a.hearth and a.hearth_user and a.hearth_password_file):
        sys.exit('--import needs --hearth, --hearth-user and --hearth-password-file')
    hpw = open(a.hearth_password_file).read().strip()
    root = a.hearth.rstrip('/') + '/remote.php/dav'
    user = urllib.parse.quote(a.hearth_user)
    targets = {'card': (first_collection(root, f'/addressbooks/users/{user}/', a.hearth_user, hpw, 'addressbook'),
                        'text/vcard; charset=utf-8', cards),
               'cal': (first_collection(root, f'/calendars/{user}/', a.hearth_user, hpw, 'calendar'),
                       'text/calendar; charset=utf-8', events)}
    for kind, (coll, ctype, items) in targets.items():
        added = kept = 0
        for fname, data in items:
            status, text = call('PUT', a.hearth.rstrip('/') + coll.rstrip('/') + '/' + urllib.parse.quote(fname),
                                a.hearth_user, hpw, data.encode(), {'Content-Type': ctype, 'If-None-Match': '*'})
            if status in (201, 204):
                added += 1
            elif status == 412:
                kept += 1
            else:
                sys.exit(f'PUT {fname} into {coll}: {status} {text[:200]}')
        print(f'{kind}: {added} added to {coll}, {kept} already there')


if __name__ == '__main__':
    main()

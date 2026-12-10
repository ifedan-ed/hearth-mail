#!/usr/bin/env python3
"""Remove calendars, contacts, files and WebDAV, and the ways to run without
Hearth, from the console schema.

The admin console builds its pages from resources/schema/schema.json.gz,
which the server serves at /api/schema. Hearth Mail removed those features
from the Rust code (docs/decisions.md, "Calendars, contacts and files
removed"); this takes them out of the schema the same way, so the console
shows no page, field, choice or permission for them.

What goes:
  * the objects, their schemas, fields, forms and lists (OBJECTS);
  * union variants and layout links that point at them;
  * enum values whose names the generated Rust parsers no longer know,
    found by comparing the string literals of the registry and trc parsers
    at BASE with the working tree (so the list can't drift from the code);
  * fields of settings that stay but are no longer read (HIDDEN_FIELDS).
    Their slots stay in the stored objects (pickled by position), only the
    console stops showing them.

What changes: defaults Hearth Mail no longer ships (DEFAULTS_REMOVED) or
ships with another value (DEFAULTS_CHANGED).

What is added: the events Hearth Mail's own code logs (EVENTS), the
settings it added to objects that stay (FIELDS), the values it added to
enums that stay (ENUM_VALUES), the descriptions that
changed meaning (DESCRIPTIONS), and the server-set properties Hearth Mail
gave stored objects (ADDED_OBJECTS, ADDED_FIELDS), described but on no form.

Usage: tools/hearth/strip-schema.py [--base REV] [--check]
  --base   the commit the features were removed from (default: the
           recorded upstream base, v27.1-rc.39); the schema is built from
           that commit's schema each time, so the result never depends on
           an earlier run
  --check  exit 1 if the schema in the tree isn't what this builds (CI)
The checksum file next to the schema is rewritten with it.
"""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / 'resources/schema/schema.json.gz'
SCHEMA_HASH = ROOT / 'resources/schema/schema.json.sha256'
PARSERS = ['crates/registry/src/schema/enums_impl.rs', 'crates/trc/src/event/enums_impl.rs',
           'crates/registry/src/schema/properties_impl.rs']

# Objects and schemas that are gone whole, with every view of them.
OBJECTS = {
    'AddressBook', 'Calendar', 'AddressBookRights', 'CalendarRights',
    'x:AddressBook', 'x:Calendar', 'x:CalendarAlarm', 'x:CalendarScheduling', 'x:FileStorage',
    'x:WebDav', 'x:ArchivedCalendarEvent', 'x:ArchivedContactCard', 'x:ArchivedFileNode',
    'x:TaskCalendarAlarmEmail', 'x:TaskCalendarAlarmNotification', 'x:TaskCalendarItipContents',
    'x:TaskCalendarItipMessage', 'VCardVersion', 'SearchCalendarField', 'SearchContactField',
    'SearchFileField',
    # Every sign-in goes through Hearth (docs/decisions.md, 2026-12-10, "One
    # mode"): the account's own password page, app passwords made here, the
    # web applications (the console), external directories, OAuth clients
    # and the OpenID provider
    'x:AccountPassword', 'x:AppPassword', 'x:Application', 'x:Directory', 'x:DirectoryBootstrap',
    'x:LdapDirectory', 'x:OAuthClient', 'x:OidcDirectory', 'x:OidcProvider', 'x:OtpAuth',
    'x:SqlAuthStore', 'x:SqlDirectory', 'DirectoryBootstrapType', 'DirectoryType',
    'JwtSignatureAlgorithm', 'OidcOpaqueTokens', 'SqlAuthStoreType',
}

# Fields of kept settings that nothing reads any more.
HIDDEN_FIELDS = {
    'x:Cache': {'contacts', 'events', 'scheduling', 'files'},
    'x:Jmap': {'parseLimitEvent', 'parseLimitContact'},
    'x:Search': {'indexCalendar', 'indexCalendarFields', 'indexContacts', 'indexContactFields'},
    'x:DataRetention': {'expungeSchedulingInboxAfter'},
    # Every sign-in goes through Hearth (2026-12-10)
    'x:Authentication': {'directoryId', 'maxAppPasswords', 'passkeysAllowed', 'passkeyRpId',
                         'maxPasskeys'},
    'x:Domain': {'allowScimProvisioning', 'directoryId', 'passkeysAllowed'},
    'x:Tenant': {'passkeysAllowed'},
    'x:Bootstrap': {'directory'},
}

# Built-in defaults Hearth Mail no longer ships (docs/decisions.md,
# 2026-12-05, "No shipped limits that refuse ordinary use"): the console
# shows these fields empty, which is no limit, as the server now has.
DEFAULTS_REMOVED = {
    'x:Http': {'rateLimitAnonymous'},
    'x:Security': {'abuseBanRate'},
    'x:Jmap': {'maxConcurrentRequests', 'maxConcurrentUploads'},
}

# Built-in defaults Hearth Mail ships with another value (docs/decisions.md,
# 2026-12-05, "Mail limits sized for ordinary use").
DEFAULTS_CHANGED = {
    ('x:Email', 'maxAttachmentSize'): 20000000,
    ('x:MtaStageData', 'maxMessages'): {'default': '100'},
    ('x:Security', 'authBanPeriod'): '1h',
    ('x:Security', 'authBanRate'): {'count': 20, 'period': '1h'},
}

# Descriptions that change meaning in Hearth Mail: the contacts are asked of
# Hearth over the channel rather than read from address books kept here; an
# address is blocked for spraying many accounts, not for one account's wrong
# passwords (auth::lockout).
DESCRIPTIONS = {
    ('x:Security', 'authBanRate'):
        'Block an address when more different logins than this had a wrong password from it '
        'within the period (spraying). Only the recovery administrator\'s password is checked '
        'here; every mailbox\'s is Hearth\'s, which counts its own.',
    ('x:Security', 'authBanPeriod'):
        'How long an address blocked for spraying stays blocked',
    ('x:SpamSettings', 'trustContacts'):
        "Never classify messages as spam if the sender is in the recipient's contacts. "
        'The contacts are asked of Hearth (HEARTH_MAIL_HEARTH_URL and HEARTH_MAIL_HEARTH_KEY_FILE); '
        'without those set, nothing is asked.',
    ('x:SpamClassifier', 'learnHamFromCard'):
        "Learn as ham the messages let through because the sender is in the recipient's "
        'contacts (see trustContacts).',
}

# Events Hearth Mail added to the trc parsers: the console lists them (the
# tracers' and alerts' event pickers) from the EventType enum. Each goes
# after the event named first.
EVENTS = [
    ('spam.dnsbl-error', {
        'name': 'spam.contacts-lookup-error',
        'label': 'Contacts lookup failed',
        'explanation': "Hearth could not be asked whether a sender is in the recipient's "
                       'contacts (unreachable, too slow, or it refused the key); the message '
                       'was scored without it.'}),
    ('smtp.directory-no-answer', {
        'name': 'smtp.daily-send-limit',
        'label': 'Daily sending limit reached',
        'explanation': 'A signed-in account submitted a message that would have taken it past '
                       'its daily sending limit (recipients in 24 hours), so the message was '
                       'refused whole.'}),
    ('auth.passkey-counter', {
        'name': 'auth.hearth-unavailable',
        'label': 'Sign-in could not be checked with Hearth',
        'explanation': "A mail program signed in, and Hearth could not be asked about its "
                       "password (unreachable, too slow, the channel's key refused). The "
                       'program was told to try again; nobody was signed in.'}),
    ('auth.hearth-unavailable', {
        'name': 'auth.sign-in-wait',
        'label': 'Sign-in held back after wrong passwords',
        'explanation': "Hearth's lockout holds a mail program's password back after wrong "
                       'tries (or the recovery administrator had several wrong passwords). The '
                       'program was told to try again later.'}),
]

# Settings Hearth Mail added to objects that stay: the field as the console
# reads it, its default (None for a switch that starts off, which the
# schema leaves out), the form it shows on and where (after the field
# named).
FIELDS = [
    ('x:Domain', 'hearthAuthOnly', {
        'description': 'Always on: every mailbox signs in with a Hearth app password. It stays '
                       'for Hearth, which reads it',
        'type': {'type': 'boolean'}, 'update': 'serverSet'},
     None, 'x:Domain', 'passkeysAllowed', 'Hearth App Passwords Only'),
    ('x:Email', 'maxDailyRecipients', {
        'description': 'The default number of recipients an account may send to in 24 hours, '
                       'counting every recipient of every message it submits. An account\'s '
                       'own maxDailyRecipients quota takes its place',
        'type': {'type': 'number', 'format': 'unsignedInteger', 'min': 1, 'max': 1000000},
        'update': 'mutable'},
     500, 'x:Email/EmailDefaults', 'maxSubmissions', 'Daily Recipients'),
]

# Console pages that went with their feature (the console builds them
# itself; the schema only links them): migrations into this server, removed
# 2026-12-07.
VIEWS_REMOVED = {'CustomComponent/Migrations'}

# Values Hearth Mail added to enums that stay, each after the value named.
ENUM_VALUES = [
    ('StorageQuota', 'maxDiskQuota', {
        'name': 'maxDailyRecipients',
        'label': 'Maximum recipients a day (daily sending limit)'}),
]

# What Hearth Mail added to stored objects (docs/decisions.md, 2026-12-05,
# "DNS records the server published"): set by the server and read through
# the API. They are described here so the schema matches what x:Domain/get
# and x:Task/get return; no form lists them, so the console's pages are as
# they were.
SERVER_SET_STRING = {'type': {'type': 'string', 'format': 'string'}, 'update': 'serverSet'}
ADDED_OBJECTS = {
    'x:PublishedDnsRecord': {
        'name': dict(SERVER_SET_STRING, description='Owner name of the record, lower case, without '
                                                    'a trailing dot'),
        'recordType': dict(SERVER_SET_STRING, description='DNS record type, such as TXT, MX, CNAME '
                                                          'or SRV'),
        'value': dict(SERVER_SET_STRING, description='Value of the record as a zone file shows it'),
    },
}
PUBLISHED_LIST = {'type': 'objectList', 'objectName': 'x:PublishedDnsRecord'}
NULLABLE_STRING = {'type': 'string', 'format': 'string', 'nullable': True}
ADDED_FIELDS = {
    ('x:Domain', 'publishedRecords'): {
        'description': 'DNS records the server itself published for this domain through its DNS '
                       'provider. Removing the domain removes exactly these from the zone; '
                       'switching DNS management to manual leaves them in place. Set by the server.',
        'type': PUBLISHED_LIST, 'update': 'serverSet'},
    ('x:TaskDnsManagement', 'removeRecords'): {
        'description': 'Published DNS records still to be removed from the zone of a domain that '
                       'was removed. Empty on a task that publishes. On a failed task, the records '
                       'left in the zone. Set by the server.',
        'type': PUBLISHED_LIST, 'update': 'serverSet'},
    ('x:TaskDnsManagement', 'domainName'): {
        'description': 'Name of the removed domain whose published DNS records this task removes',
        'type': NULLABLE_STRING, 'update': 'serverSet'},
    ('x:TaskDnsManagement', 'dnsServerId'): {
        'description': 'DNS provider account the removed domain published through',
        'type': {'type': 'objectId', 'objectName': 'x:DnsServer', 'nullable': True},
        'update': 'serverSet'},
    ('x:TaskDnsManagement', 'origin'): {
        'description': 'DNS zone of the removed domain, when it is not the domain name itself',
        'type': NULLABLE_STRING, 'update': 'serverSet'},
}


def literals(text):
    return set(re.findall(r'"((?:[^"\\]|\\.)*)"', text))


def removed_names(base):
    """String literals the generated parsers had at `base` and no longer have."""
    gone = set()
    for path in PARSERS:
        old = subprocess.check_output(['git', 'show', f'{base}:{path}'], cwd=ROOT, text=True)
        new = (ROOT / path).read_text()
        gone |= literals(old) - literals(new)
    return gone


def refers_to_removed(node):
    """A schema node pointing at a removed object or view."""
    if not isinstance(node, dict):
        return False
    for key in ('schemaName', 'viewName', 'objectName', 'object'):
        value = node.get(key)
        if isinstance(value, str) and (value.split('/')[0] in OBJECTS or value in VIEWS_REMOVED):
            return True
    return False


def prune(node, gone_enum_names):
    if isinstance(node, dict):
        if 'link' in node and refers_to_removed(node['link']):
            return None
        if 'container' in node:
            inner = prune(node['container'], gone_enum_names)
            if inner is None or not inner.get('items'):
                return None
            node['container'] = inner
            return node
        if refers_to_removed(node):
            return None
        for key in list(node):
            value = prune(node[key], gone_enum_names)
            if value is None:
                del node[key]
            else:
                node[key] = value
        return node
    if isinstance(node, list):
        out = []
        for item in node:
            value = prune(item, gone_enum_names)
            if value is not None:
                out.append(value)
        return out
    return node


def strip(schema, gone):
    for section in ('objects', 'schemas', 'fields', 'forms', 'lists', 'enums'):
        for name in list(schema.get(section, {})):
            if name.split('/')[0] in OBJECTS:
                del schema[section][name]
    # Enum values the code no longer parses
    for name, values in schema['enums'].items():
        if isinstance(values, list):
            schema['enums'][name] = [v for v in values
                                     if not (isinstance(v, dict) and v.get('name') in gone)]
    # Fields of kept settings nothing reads
    for obj, props in HIDDEN_FIELDS.items():
        fields = schema['fields'].get(obj, {})
        for prop in props:
            fields.get('properties', {}).pop(prop, None)
            fields.get('defaults', {}).pop(prop, None)
        form = schema['forms'].get(obj)
        if form:
            for section in form.get('sections', []):
                section['fields'] = [f for f in section.get('fields', [])
                                     if f.get('name') not in props]
            form['sections'] = [s for s in form.get('sections', []) if s.get('fields')]
    for obj, props in DEFAULTS_REMOVED.items():
        for prop in props:
            del schema['fields'][obj]['defaults'][prop]
    for (obj, prop), value in DEFAULTS_CHANGED.items():
        schema['fields'][obj]['defaults'][prop] = value
    for (obj, prop), text in DESCRIPTIONS.items():
        schema['fields'][obj]['properties'][prop]['description'] = text
    for obj, prop, field, default, form, after, label in FIELDS:
        schema['fields'][obj]['properties'][prop] = field
        if default is not None:
            schema['fields'][obj].setdefault('defaults', {})[prop] = default
        for section in schema['forms'][form]['sections']:
            names = [f['name'] for f in section['fields']]
            if after in names:
                section['fields'].insert(names.index(after) + 1, {'name': prop, 'label': label})
    for name, after, value in ENUM_VALUES:
        values = schema['enums'][name]
        at = next(i for i, v in enumerate(values) if v['name'] == after)
        values.insert(at + 1, value)
    events = schema['enums']['EventType']
    for after, event in EVENTS:
        at = next(i for i, e in enumerate(events) if e['name'] == after)
        events.insert(at + 1, event)
    for name, properties in ADDED_OBJECTS.items():
        schema['schemas'][name] = {'type': 'single', 'schemaName': name}
        schema['fields'][name] = {'properties': properties}
    for (obj, prop), field in ADDED_FIELDS.items():
        schema['fields'][obj]['properties'][prop] = field
    # Defaults keyed by a removed enum value (the CalDAV, CardDAV and WebDAV
    # service entries of x:SystemSettings)
    for fields in schema['fields'].values():
        for value in fields.get('defaults', {}).values():
            if isinstance(value, dict):
                for key in [k for k in value if k in gone]:
                    del value[key]
    for section in ('schemas', 'forms', 'lists', 'layouts', 'dashboards'):
        schema[section] = prune(schema[section], gone)
    # The settings group that held file storage keeps only sharing
    for layout in schema['layouts']:
        for item in layout.get('items', []):
            container = item.get('container') if isinstance(item, dict) else None
            if container and container.get('name') == 'Files & Sharing':
                container['name'] = 'Sharing'
    return schema


def renamed(text):
    """The schema's text with inbuxa's names as Hearth Mail's."""
    spec = importlib.util.spec_from_file_location(
        'rename_to_hearth_mail', ROOT / 'tools/fork/rename-to-hearth-mail.py')
    rename = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rename)
    # Bare values the rename's rules leave to a person, as main has them:
    # database names and users in SQL spelling, the rest as a program's.
    for old, new in (('"authUsername":"inbuxa"', '"authUsername":"hearth_mail"'),
                     ('"database":"inbuxa"', '"database":"hearth_mail"'),
                     ('"prefix":"inbuxa"', '"prefix":"hearth-mail"'),
                     ('"placeholder":"inbuxa"', '"placeholder":"hearth-mail"')):
        text = text.replace(old, new)
    undecided = []
    out = ''.join(rename.rename_line(line, 'resources/schema/schema.json', undecided)
                  for line in text.splitlines(keepends=True))
    if undecided:
        sys.exit(f'strip-schema: the rename left {len(undecided)} name(s) undecided in the schema')
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='v27.1-rc.39')
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    base = subprocess.check_output(['git', 'show', f'{args.base}:resources/schema/schema.json.gz'],
                                   cwd=ROOT)
    # The base is upstream inbuxa's schema: its names become Hearth Mail's
    # first, by the rules the code was renamed with (tools/fork/
    # rename-to-hearth-mail.py), so the parsers' renamed values are kept.
    schema = json.loads(renamed(gzip.decompress(base).decode('utf-8')))
    before = json.dumps(schema, sort_keys=True)
    gone = removed_names(args.base)
    schema = strip(schema, gone)
    after = json.dumps(schema, sort_keys=True)
    if args.check:
        current = json.loads(gzip.decompress(SCHEMA.read_bytes()))
        if json.dumps(current, sort_keys=True) != after:
            print('resources/schema/schema.json.gz is not what tools/hearth/strip-schema.py '
                  'builds; run it', file=sys.stderr)
            sys.exit(1)
        return
    # Same encoding as tools/fork/expr-schema.py, so the two agree on the
    # bytes and on the checksum the console caches the schema by.
    text = json.dumps(schema, ensure_ascii=False, separators=(',', ':'))
    out = gzip.compress(text.encode('utf-8'), compresslevel=9, mtime=0)
    digest = base64.urlsafe_b64encode(hashlib.sha256(out).digest()).decode().rstrip('=')
    SCHEMA.write_bytes(out)
    SCHEMA_HASH.write_text(digest)
    print(f'schema: {len(before)} -> {len(after)} bytes; {len(gone)} names gone from the parsers')


if __name__ == '__main__':
    main()

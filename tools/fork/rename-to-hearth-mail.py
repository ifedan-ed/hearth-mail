#!/usr/bin/env python3
"""
The upstream fork's name ("inbuxa") replaced by Hearth Mail's, once.

    tools/fork/rename-to-hearth-mail.py DIR            # apply to a git checkout
    tools/fork/rename-to-hearth-mail.py DIR --dry-run  # say what would change
    tools/fork/rename-to-hearth-mail.py --self-test

`main` was renamed with this on 2026-12-06 (docs/decisions.md, "The name").
It stays for one use: a branch cut before that day is renamed with it
before it is rebased, so its lines meet main's already renamed. Do not run
it on a tree that is already renamed for any other reason.

One name each, chosen by where the old one stood:

    Hearth Mail     prose and comments, the name protocols greet with
    hearth-mail     programs, containers, paths, wire names (urn:, vnd.,
                    JMAP `hearth-mail:Type/method`, headers, DNS labels)
    hearth_mail     Rust modules and crates in code, SQL names
    HEARTH_MAIL_    settings read from the environment, constants
    HearthMail      Rust types and variants; hearthMail in camelCase JSON

What keeps the old name (tools/fork/name-allowlist.txt and docs/decisions.md
say why for each): copyright and "Modified by ... for INBUXA" notices,
upstream's addresses (its repositories, registry, releases and website),
sentences that say where the code came from, the dated history files, and
the two store keys of the spam filter's model.
"""
import re
import subprocess
import sys
from pathlib import Path

# Files that are history or other people's text: never changed.
SKIP_FILES = {
    'CHANGELOG.md', 'THIRD-PARTY.md', 'LICENSE', 'Cargo.lock',
    'docs/progress.md', 'docs/decisions.md', 'docs/cutover.md',
    'docs/img/cutover.json', 'docs/img/cutover.svg',
    'tools/fork/name-allowlist.txt', 'tools/fork/rename-to-hearth-mail.py',
    'tools/export/gitleaks-upstream-fixtures.txt', 'tools/export/public-deny-ours.txt',
}
SKIP_DIRS = ('LICENSES/', 'UPGRADING/', 'docs/reviews/', 'docs/fork/', 'docs/handoff/', '.git/')

# A line with one of these keeps the old name wherever it stands on it.
KEEP_LINE = re.compile(
    r'(?i)SPDX-FileCopyrightText:|\bcopyright\b|©|Modified by Coffey Labs'
    r'|INBUXA_SPAM_(?:TRAIN_DATA|CLASSIFIER_MODEL)')
# Upstream's own addresses and artefacts, kept inside a line that changes.
KEEP_SPAN = re.compile(
    r'(?i)(?:https?://)?(?:git|registry)\.coffeylabs\.org/inbuxa/inbuxa-[a-z]+(?:\.git)?(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]+)?'
    r'|(?:https?://)?github\.com/inbuxa/[A-Za-z0-9._/${}-]*'
    r'|inbuxa-migrate-linux-[A-Za-z0-9._${}-]*'
    r'|(?:https?://)?(?:docs\.)?inbuxa\.org[A-Za-z0-9._/-]*'
    # Where the code came from: "a fork of inbuxa", "upstream inbuxa",
    # "inbuxa 27.1-rc.39" (the release the fork was cut from).
    r'|\bfork(?:ed)?\s+(?:of|from)\s+inbuxa\b|\bforked\s+inbuxa\b|\bupstream\s+inbuxa\b(?:\'s)?'
    r'|\binbuxa\s+(?:v?27\.1|\(itself)[A-Za-z0-9.-]*'
    r'|\bfrom\s+inbuxa\b(?=\s*(?:\(|,|\.|;|$))')

IDENT = 'A-Za-z0-9'


def rename_token(m):
    """The new spelling of one occurrence, from its case and its neighbours."""
    s, a, b = m.string, m.start(), m.end()
    word = m.group(0)
    prev, nxt = s[a - 1:a], s[b:b + 1]
    prev2, nxt2 = s[max(0, a - 2):a], s[b:b + 2]
    if word == 'INBUXA':
        if nxt == '_' or prev == '_':
            return 'HEARTH_MAIL'
        if prev == '-' or nxt == '-':
            return 'HEARTH-MAIL'
        return 'Hearth Mail'
    if word == 'Inbuxa':
        if prev == '-' or nxt == '-':
            return 'Hearth-Mail'
        if re.match(f'[{IDENT}_]', nxt) or re.match(f'[{IDENT}_:.]', prev):
            return 'HearthMail'
        return 'Hearth Mail'
    if word != 'inbuxa':
        return word  # an odd mixed case: left for a person
    if nxt == '_':
        return 'hearth_mail'
    if nxt == '-':
        return 'hearth-mail'
    if prev == '_' or prev2 == '::' or nxt2 == '::':
        return 'hearth_mail'
    if re.match('[A-Z]', nxt) and not prev.isalpha():
        return 'hearthMail' if nxt != ':' else 'hearth-mail'
    if nxt == ':' and re.match('[A-Za-z]', s[b + 1:b + 2]):
        return 'hearth-mail'  # urn:inbuxa:jmap, inbuxa:LegalHold/set
    if prev in ('-', '.', '/', ':', '@', '=') or nxt in ('.', '/') and re.match(f'[{IDENT}]', s[b + 1:b + 2]):
        return 'hearth-mail'
    return None  # a bare word: prose or a name in code, decided by bare_word


# Bare words in code that are names, not prose: (pattern around the word, new).
BARE_CODE = [
    (re.compile(r'(-p|--package|--bin|-u|--user|groupadd[^\n]*|useradd[^\n]*|USER|chown|name\s*=\s*"|name:\s*)\s*$'), 'hearth-mail'),
]


def bare_word(line, a, b, path):
    """A bare lowercase `inbuxa`: a program or account name in code, the
    product's name in a sentence."""
    before, after = line[:a], line[b:]
    suffix = Path(path).suffix
    for pat, new in BARE_CODE:
        if pat.search(before):
            return new
    if before.endswith('"') and after.startswith('".to_string()'):
        return 'hearth_mail'  # the registry's default SQL database and user
    if before.endswith('"') and after.startswith('"') or before.endswith("'") and after.startswith("'"):
        return None  # a lone literal: a person decides (listed by the run)
    if suffix in ('.yml', '.yaml', '.toml', '.json', '.hcl', '.service', '.plist') and not re.search(r'#|//|description', before):
        return 'hearth-mail'
    if (before.endswith((':', '/', ' ')) and re.match(r'[:/]\S', after) and suffix in ('.sh', '')
            and '#' not in before and '//' not in before):
        return 'hearth-mail'
    return 'Hearth Mail'


WORD = re.compile(r'inbuxa', re.IGNORECASE)


def rename_line(line, path, undecided):
    if KEEP_LINE.search(line):
        return line
    kept = [(m.start(), m.end()) for m in KEEP_SPAN.finditer(line)]
    out, last = [], 0
    for m in WORD.finditer(line):
        a, b = m.start(), m.end()
        if any(ka <= a and b <= kb for ka, kb in kept):
            continue
        new = rename_token(m)
        if new is None:
            new = bare_word(line, a, b, path)
        if new is None:
            undecided.append((path, line.strip()))
            continue
        out.append(line[last:a])
        out.append(new)
        last = b
    out.append(line[last:])
    return ''.join(out)


def rename_path(path):
    """A file's new path: each part by the same rules, as a name in code."""
    def part(p):
        def tok(m):
            new = rename_token(m)
            if new is not None:
                return new
            return 'hearth_mail' if p.endswith('.rs') or '.' not in p and '_' in p else 'hearth-mail'
        return WORD.sub(tok, p)
    parts = path.split('/')
    # A Rust module folder (crates/jmap/src/inbuxa) is a module name.
    return '/'.join(
        'hearth_mail' if p == 'inbuxa' and i > 0 and 'src' in parts[:i] else part(p)
        for i, p in enumerate(parts))


def skipped(path):
    return path in SKIP_FILES or path.startswith(SKIP_DIRS)


def run(root, dry):
    files = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'], check=True, capture_output=True).stdout.decode().split('\0')
    undecided, changed, moved = [], 0, 0
    for path in filter(None, files):
        if skipped(path):
            continue
        full = root / path
        if full.is_symlink() or not full.is_file():
            continue
        raw = full.read_bytes()
        if b'\0' not in raw[:8192] and re.search(rb'(?i)inbuxa', raw):
            text = raw.decode('utf-8', errors='surrogateescape')
            new = ''.join(rename_line(line, path, undecided) for line in text.splitlines(keepends=True))
            if new != text:
                changed += 1
                if not dry:
                    full.write_bytes(new.encode('utf-8', errors='surrogateescape'))
        new_path = rename_path(path)
        if new_path != path:
            moved += 1
            if dry:
                print(f'move {path} -> {new_path}')
            else:
                (root / new_path).parent.mkdir(parents=True, exist_ok=True)
                subprocess.run(['git', '-C', str(root), 'mv', path, new_path], check=True)
    print(f'{changed} file(s) changed, {moved} moved, {len(undecided)} line(s) left for a person:')
    for path, line in undecided:
        print(f'  {path}: {line[:160]}')


def self_test():
    cases = [
        ('std::env::var(format!("INBUXA_{name}"))', 'x.rs', 'std::env::var(format!("HEARTH_MAIL_{name}"))'),
        ('use store::SUBSPACE_INBUXA;', 'x.rs', 'use store::SUBSPACE_HEARTH_MAIL;'),
        ('MtaRoute::InbuxaRelay(inner) => x', 'x.rs', 'MtaRoute::HearthMailRelay(inner) => x'),
        ('Capability::Inbuxa => "urn:inbuxa:jmap",', 'x.rs', 'Capability::HearthMail => "urn:hearth-mail:jmap",'),
        ('["inbuxa:LegalHold/set", {}]', 'x.rs', '["hearth-mail:LegalHold/set", {}]'),
        ('use inbuxa_features::audit;', 'x.rs', 'use hearth_mail_features::audit;'),
        ('crate::inbuxa::audit::recorded', 'x.rs', 'crate::hearth_mail::audit::recorded'),
        ('inbuxa-features = { path = "../features" }', 'Cargo.toml', 'hearth-mail-features = { path = "../features" }'),
        ('format!("_inbuxa-verification.{name}")', 'x.rs', 'format!("_hearth-mail-verification.{name}")'),
        ('"vnd.inbuxa.while"', 'x.rs', '"vnd.hearth-mail.while"'),
        ('X-Inbuxa-Relay: held', 'x.rs', 'X-Hearth-Mail-Relay: held'),
        ('"inbuxaRelay"', 'x.json', '"hearthMailRelay"'),
        ('// inbuxa: K-S7: cargo-auditable', 'Dockerfile', '// Hearth Mail: K-S7: cargo-auditable'),
        ('// INBUXA: #458, see x', 'x.rs', '// Hearth Mail: #458, see x'),
        ('VOLUME ["/etc/inbuxa", "/var/lib/inbuxa"]', 'Dockerfile', 'VOLUME ["/etc/hearth-mail", "/var/lib/hearth-mail"]'),
        ('ci/cargo.sh build -p inbuxa --locked', 'README.md', 'ci/cargo.sh build -p hearth-mail --locked'),
        ('database: "inbuxa".to_string(),', 'x.rs', 'database: "hearth_mail".to_string(),'),
        (' * Modified by Coffey Labs in 2026 for INBUXA.', 'x.rs', ' * Modified by Coffey Labs in 2026 for INBUXA.'),
        ('It is a fork of inbuxa (itself a fork of Stalwart).', 'README.md', 'It is a fork of inbuxa (itself a fork of Stalwart).'),
        ('[inbuxa Admin](https://git.coffeylabs.org/inbuxa/inbuxa-admin)', 'README.md', '[Hearth Mail Admin](https://git.coffeylabs.org/inbuxa/inbuxa-admin)'),
        ('SPAM_TRAINER_KEY: &[u8] = "INBUXA_SPAM_TRAIN_DATA.lz4"', 'x.rs', 'SPAM_TRAINER_KEY: &[u8] = "INBUXA_SPAM_TRAIN_DATA.lz4"'),
        ('inbuxa signs it with DKIM', 'README.md', 'Hearth Mail signs it with DKIM'),
    ]
    bad = 0
    for line, path, want in cases:
        got = rename_line(line, path, [])
        if got != want:
            bad += 1
            print(f'FAIL {line!r}\n  got  {got!r}\n  want {want!r}')
    for path, want in [('crates/jmap/src/inbuxa/audit.rs', 'crates/jmap/src/hearth_mail/audit.rs'),
                       ('crates/email/src/inbuxa_lock.rs', 'crates/email/src/hearth_mail_lock.rs'),
                       ('resources/systemd/inbuxa.service', 'resources/systemd/hearth-mail.service'),
                       ('resources/apparmor.d/inbuxa', 'resources/apparmor.d/hearth-mail'),
                       ('img/brand/inbuxa-icon.svg', 'img/brand/hearth-mail-icon.svg')]:
        got = rename_path(path)
        if got != want:
            bad += 1
            print(f'FAIL path {path}: got {got}, want {want}')
    print('self-test:', 'failed' if bad else f'{len(cases)} lines and 5 paths as expected')
    return 1 if bad else 0


def main():
    args = sys.argv[1:]
    if args == ['--self-test']:
        return self_test()
    if not args or args[0].startswith('-'):
        sys.exit(__doc__)
    run(Path(args[0]).resolve(), '--dry-run' in args[1:])
    return 0


if __name__ == '__main__':
    sys.exit(main())

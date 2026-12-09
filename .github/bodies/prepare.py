"""Turns the dumped bodies into pages for render.mjs: the HTML part of the
MIME body (mime.eml), and every page's cid: pictures as data: URLs from
the message's parts. Also the body as the server sent it before
2026-12-08 for a small limit: the HTML cut at the byte. Branch
eas-mime-repair-ci only."""
import base64, email, email.policy, sys, pathlib

dump, out = map(pathlib.Path, sys.argv[1:])
out.mkdir(parents=True, exist_ok=True)
message = email.message_from_bytes((dump / "mime.eml").read_bytes(), policy=email.policy.default)
cids, html = {}, None
for part in message.walk():
    if part.get("Content-ID"):
        cids[part["Content-ID"].strip("<>")] = f"data:{part.get_content_type()};base64," + base64.b64encode(part.get_payload(decode=True)).decode()
    elif part.get_content_type() == "text/html" and html is None:
        html = part.get_content()

def pictures(text):
    for cid, url in cids.items():
        text = text.replace(f"cid:{cid}", url)
    return text

(out / "mime-html.html").write_text(pictures(html))
# Other MIME bodies: their HTML part as a mail program loads it, alone.
for eml in dump.glob("*-mime.eml"):
    part = next(p for p in email.message_from_bytes(eml.read_bytes(), policy=email.policy.default).walk() if p.get_content_type() == "text/html")
    (out / (eml.stem + "-html.html")).write_text(part.get_content())
for page in dump.glob("*.html"):
    (out / page.name).write_text(pictures(page.read_text()))
whole = (dump / "html.html").read_bytes()
(out / "old-html-cut-5120.html").write_text(pictures(whole[:5128].decode("utf-8", "ignore")))
(out / "old-html-cut-2000.html").write_text(pictures(whole[:2008].decode("utf-8", "ignore")))

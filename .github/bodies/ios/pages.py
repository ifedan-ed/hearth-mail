"""Pages for the iOS simulator: each shape the phone could take of the
made-up message (tests/resources/activesync/owa-reply-quoted-notice.eml),
before and after the repair, as the server returned them in the
activesync suite (HEARTH_MAIL_BODY_DUMP). A measuring script is added
at the very end of each page (it changes neither its mode nor its
layout) that reports overlapping text to the local server and scrolls
to ?y=. Branch eas-mime-repair-ci only."""
import email, email.policy, pathlib, sys

dump, out, source = map(pathlib.Path, sys.argv[1:4])
out.mkdir(parents=True, exist_ok=True)
probe = (pathlib.Path(__file__).parent / "probe.js").read_text()

def html_of(raw):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    return next(p for p in msg.walk() if p.get_content_type() == "text/html").get_content()

original = html_of(source.read_bytes())
pages = {
    # HTML (type 2) as the server sent it before the fix: the stored
    # document, its charset declaration said UTF-8.
    "type2-before": original.replace("charset=Windows-1252", "charset=utf-8"),
    "type2-after": (dump / "owa-notice.html").read_text(),
    # MIME (type 4): the HTML part on its own, as Mail renders it.
    "mime-before": original,
    "mime-after": html_of((dump / "owa-notice-mime.eml").read_bytes()),
}
for name, html in pages.items():
    (out / f"{name}.html").write_text(html + "<script>" + probe + "</script>", encoding="utf-8")
print("\n".join(sorted(pages)))

#!/usr/bin/env python3
"""The suite's people on a throwaway Hearth, as they would set themselves up.

For each of ann and bob (made before by `hearth user create`): signs in,
makes an app password of the Mail scope (what a phone's mail app signs in
with, and the only kind Hearth shows its Notes to) and writes it to OUT as
ACTIVESYNC_<WHO>_SECRET=... (mode 600; an env file for the suite's run).
For ann it also makes the notebook "Phone notes" with a page "Trip" that
holds more than text (a heading and a list), for the replay's refused edit.

    hearth-people.py URL PUBLIC_URL PASSWORDS_FILE OUT

URL is where this script reaches Hearth; PUBLIC_URL is Hearth's own
address (its PUBLIC_URL), sent as Origin. PASSWORDS_FILE has one
"username password" a line. Prints nothing secret.
"""
import http.cookiejar
import json
import os
import sys
import urllib.request

url, public_url, passwords_file, out = sys.argv[1:]


class Browser:
    """One signed-in browser: its cookies and CSRF token."""

    def __init__(self):
        jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        self.csrf = ""

    def call(self, method, path, body):
        request = urllib.request.Request(
            url + "/api/v1" + path,
            data=json.dumps(body).encode(),
            method=method,
            headers={"Content-Type": "application/json", "Origin": public_url, "X-CSRF-Token": self.csrf},
        )
        try:
            with self.opener.open(request) as response:
                answer = json.load(response)
        except urllib.error.HTTPError as err:
            sys.exit(f"{method} {path}: {err.code} {err.read().decode(errors='replace')[:500]}")
        if isinstance(answer, dict) and answer.get("csrf"):
            self.csrf = answer["csrf"]
        return answer

    def sign_in(self, login, password):
        self.call("POST", "/auth/signin", {"login": login, "password": password})
        # Making an app password needs the password confirmed just before.
        self.call("POST", "/auth/confirm", {"password": password})


def text(words, **marks):
    node = {"type": "text", "text": words}
    if marks:
        node["marks"] = [{"type": name} for name in marks]
    return node


# A page that is more than plain paragraphs: Hearth never lets a phone
# overwrite it.
TRIP = {
    "type": "doc",
    "content": [
        {"type": "heading", "attrs": {"level": 2}, "content": [text("Trip")]},
        {"type": "paragraph", "content": [text("Pack "), text("bags", bold=True), text(".")]},
        {
            "type": "bulletList",
            "content": [{"type": "listItem", "content": [{"type": "paragraph", "content": [text("Passport")]}]}],
        },
    ],
}

lines = []
for line in open(passwords_file):
    name, password = line.split()
    browser = Browser()
    browser.sign_in(name, password)
    made = browser.call("POST", "/me/app-passwords", {"name": "ActiveSync replay", "scope": "mail"})
    lines.append(f"ACTIVESYNC_{name.upper()}_SECRET={made['secret']}")
    if name == "ann":
        notebook = browser.call("POST", "/notes/notebooks", {"name": "Phone notes"})
        section = notebook["sections"][0]["id"]
        browser.call("POST", f"/notes/sections/{section}/pages", {"title": "Trip", "doc": TRIP})

fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write("\n".join(lines) + "\n")
print("people ready:", len(lines))

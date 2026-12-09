"""Serves the pages and appends each page's report (POST /report) to
reports.jsonl. Branch eas-mime-repair-ci only."""
import http.server, sys, os
os.chdir(sys.argv[1])
class H(http.server.SimpleHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open("reports.jsonl", "ab") as f:
            f.write(body + b"\n")
        self.send_response(204); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", 8123), H).serve_forever()

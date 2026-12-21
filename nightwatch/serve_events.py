"""serve_events.py - serve the Night watch dashboard live on your machine.

Run it from the folder where your agents write events.jsonl:

    python3 nightwatch/serve_events.py

Open http://127.0.0.1:8787/owl_watch.html - the page switches to Live mode
and polls events.jsonl every second. Binds to 127.0.0.1 only and serves
just the dashboard and the event log, nothing else in the folder.
"""
import http.server
import os
import socketserver

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("NIGHTWATCH_PORT", "8787"))
ALLOWED = {"/owl_watch.html", "/events.jsonl"}


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/owl_watch.html")
            self.end_headers()
            return
        if path not in ALLOWED:
            self.send_error(404)
            return
        if path == "/owl_watch.html":
            file_path = os.path.join(HERE, "owl_watch.html")
        else:
            file_path = os.path.join(os.getcwd(), "events.jsonl")
            if not os.path.exists(file_path):
                open(file_path, "a").close()
        with open(file_path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8" if path.endswith(".html") else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as httpd:
        print(f"Night watch live at http://127.0.0.1:{PORT}/owl_watch.html")
        httpd.serve_forever()

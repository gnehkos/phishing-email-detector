"""
app.py - opens the Phishing Email Detector on this computer.

Double-click this file. Your browser opens the detector; close the black window to stop it.

It shows exactly the same page as the GitHub website (the docs/ folder), so every update
appears in both places. The detection runs in the browser (docs/detector.js) using the
model trained in Python (train.py -> docs/model.json). Only Python's standard library is
needed, so nothing has to be installed.
"""
import socket
import sys
import threading
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DOCS = Path(__file__).resolve().parent / "docs"


class NoCacheHandler(SimpleHTTPRequestHandler):
    """Always send the newest files, so a change shows up after a normal refresh."""

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *args):  # keep the black window quiet
        pass


def free_port(start):
    """Port 5000 is reserved by Windows on some laptops, so start at 8000 and skip busy ports."""
    for port in range(start, start + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise OSError(f"No free port between {start} and {start + 19}")


def main():
    if not (DOCS / "model.json").exists():
        raise SystemExit("docs/model.json is missing. Double-click train.py first.")
    port = free_port(int(sys.argv[1]) if len(sys.argv) > 1 else 8000)
    url = f"http://127.0.0.1:{port}"
    server = ThreadingHTTPServer(("127.0.0.1", port), partial(NoCacheHandler, directory=str(DOCS)))
    print("=" * 60)
    print(f"  Phishing Email Detector is running at {url}")
    print("  Your browser will open by itself.")
    print("  Close this window to stop the detector.")
    print("=" * 60)
    threading.Timer(1.0, webbrowser.open, [url]).start()
    server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (Exception, SystemExit) as e:
        print(f"\n{e}")
        try:
            input("\nPress Enter to close this window...")
        except EOFError:
            pass

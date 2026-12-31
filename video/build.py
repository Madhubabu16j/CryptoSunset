"""Inline the logo, app screenshots and voice into video/build/index.html (the tour) and video/build/short.html
(the short cut), then serve them on 127.0.0.1 so a browser can draw and encode them. Finished MP4 files are
POSTed back to /save and written to video/out/. Build-time only; nothing here is part of CryptoSunset itself.

    python video/voices.py PATH_TO_EDGE_TTS_LIBS                 # voice/NN.mp3 from script.txt
    python video/voices.py PATH_TO_EDGE_TTS_LIBS video/short      # short/voice/NN.mp3
    python video/build.py [port]

Open http://127.0.0.1:PORT/ (or /short.html) and run  render("CryptoSunset-tour", "CryptoSunset-tour-phone")
in the page: it draws every frame and writes the 1080p and 720p MP4 files. No ffmpeg needed.
"""
import http.server
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SHOTS = {"overview": "overview-dark", "certificates": "certificates-dark", "chain": "chain-dark",
         "timeline": "timeline-dark", "proof": "proof-dark", "computer": "this-computer"}


def served(path, name):
    """Copy a picture or voice line next to the page and return its address (small separate files load
    reliably; one page with everything inlined was several MB)."""
    os.makedirs(os.path.join(HERE, "build", "media"), exist_ok=True)
    shutil.copyfile(path, os.path.join(HERE, "build", "media", name))
    return "media/" + name


def build():
    data = {"logo": served(os.path.join(ROOT, "assets", "logo.png"), "logo.png")}
    for k, name in SHOTS.items():
        data[k] = served(os.path.join(ROOT, "docs", "screenshots", name + ".png"), k + ".png")
    with open(os.path.join(HERE, "video.html"), encoding="utf-8") as fh:
        page = fh.read()
    os.makedirs(os.path.join(HERE, "build"), exist_ok=True)
    for out, vdir, cut in (("index.html", "voice", "full"), ("short.html", os.path.join("short", "voice"), "short")):
        vdir = os.path.join(HERE, vdir)
        voice = [served(os.path.join(vdir, n), f"{cut}-{n}") for n in sorted(os.listdir(vdir)) if n.endswith(".mp3")]
        p = page.replace('const CUT = "full";', f'const CUT = "{cut}";', 1)
        p = p.replace("const DATA = {}, VOICE = [];", f"const DATA = {json.dumps(data)}, VOICE = {json.dumps(voice)};", 1)
        with open(os.path.join(HERE, "build", out), "w", encoding="utf-8") as fh:
            fh.write(p)
        print(f"built video/build/{out} ({len(p):,} bytes, {len(voice)} voice lines)")


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=os.path.join(HERE, "build"), **kw)

    def log_message(self, *a):
        pass   # one line per request filled the launcher's output pipe and stalled the server

    def do_POST(self):
        m = re.match(r"/save\?name=([\w.-]+)&ext=(mp4)&at=(\d+)&size=(\d+)$", self.path)
        if not m:
            self.send_error(404)
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        out = os.path.join(HERE, "out")
        os.makedirs(out, exist_ok=True)
        p = os.path.join(out, f"{m.group(1)}.{m.group(2)}")
        at, size = int(m.group(3)), int(m.group(4))
        if at == 0:   # a new file: make it the full size, then each piece is written at its own place
            with open(p, "wb") as fh:
                fh.truncate(size)
        with open(p, "r+b") as fh:
            fh.seek(at)
            fh.write(body)
        self.send_response(200)
        self.end_headers()


if __name__ == "__main__":
    build()
    port = int(os.environ.get("PORT") or (sys.argv[1] if len(sys.argv) > 1 else 8771))
    http.server.ThreadingHTTPServer.allow_reuse_address = False   # on Windows a busy port would otherwise be shared
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"serving http://127.0.0.1:{port}/", flush=True)
    server.serve_forever()

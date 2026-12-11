"""Pu1se — запуск однією командою:  python run.py
Відкриває http://localhost:8000 у браузері. Жодних бібліотек встановлювати не треба.
"""
import json
import os
import sys
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from soc.analyzer import analyze  # noqa: E402
from soc.ticket import make_ticket, ai_status  # noqa: E402

PORT = int(os.environ.get("PORT", "8000"))
DATA = ROOT / "data"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT / "static"), **kw)

    def log_message(self, fmt, *args):
        if "/api/" in (args[0] if args else ""):
            sys.stderr.write("  " + fmt % args + "\n")

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/status":
            return self._json({"ai": ai_status()})
        if self.path.startswith("/api/demo"):
            name = "clean_logs.log" if "clean" in self.path else "demo_logs.log"
            f = DATA / name
            if not f.exists():
                import generate_logs
                generate_logs.main()
            return self._json({"name": name, "text": f.read_text(encoding="utf-8")})
        return super().do_GET()

    def do_POST(self):
        if self.path != "/api/analyze":
            return self._json({"error": "not found"}, 404)
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > 50 * 1024 * 1024:
                return self._json({"error": "Файл завеликий (макс. 50 МБ)"}, 413)
            req = json.loads(self.rfile.read(length) or b"{}")
            t0 = time.perf_counter()
            result = analyze(req.get("text", ""))
            for inc in result["incidents"]:
                inc["ticket"] = make_ticket(inc, use_ai=req.get("use_ai", True))
            result["metrics"]["total_seconds"] = round(time.perf_counter() - t0, 2)
            return self._json(result)
        except Exception as e:
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)


def main():
    st = ai_status()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    url = f"http://localhost:{PORT}"
    print("=" * 60)
    print(f"  Pu1se запущено:  {url}")
    print(f"  AI-тікети: {'Claude (' + st['model'] + ')' if st['available'] else 'офлайн-шаблон (ключ API не задано)'}")
    print("  Щоб зупинити — натисніть Ctrl+C")
    print("=" * 60)
    if "--no-browser" not in sys.argv:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nЗупинено.")


if __name__ == "__main__":
    main()

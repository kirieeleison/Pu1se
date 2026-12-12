// Pu1se: режим без сервера (GitHub Pages).
// Якщо Python-сервер (run.py) недоступний, запити до api/* обробляються
// прямо в браузері: той самий Python-код з soc/ виконується через Pyodide.
(function () {
  const realFetch = window.fetch.bind(window);
  let mode = null; // "server" | "browser"
  let pyReady = null;

  const json = (obj) => new Response(JSON.stringify(obj), { headers: { "Content-Type": "application/json" } });

  async function detect() {
    if (mode) return mode;
    try {
      const r = await realFetch("api/status");
      const ok = r.ok && (r.headers.get("Content-Type") || "").includes("json");
      mode = ok ? "server" : "browser";
    } catch (e) { mode = "browser"; }
    return mode;
  }

  function loadScript(src) {
    return new Promise((res, rej) => { const s = document.createElement("script"); s.src = src; s.onload = res; s.onerror = rej; document.head.appendChild(s); });
  }

  function initPython() {
    if (pyReady) return pyReady;
    pyReady = (async () => {
      await loadScript("pyodide/pyodide.js");
      const py = await loadPyodide({ indexURL: new URL("pyodide/", location.href).href });
      py.FS.mkdirTree("/app/soc");
      for (const f of ["__init__.py", "parser.py", "analyzer.py", "ticket.py"]) {
        const src = await (await realFetch("py/soc/" + f)).text();
        py.FS.writeFile("/app/soc/" + f, src);
      }
      py.runPython(`
import sys, json, time
sys.path.insert(0, "/app")
from soc.analyzer import analyze
from soc.ticket import make_ticket

def pu1se_analyze(text):
    t0 = time.perf_counter()
    result = analyze(text)
    for inc in result["incidents"]:
        inc["ticket"] = make_ticket(inc, use_ai=False)
    result["metrics"]["total_seconds"] = round(time.perf_counter() - t0, 2)
    return json.dumps(result, ensure_ascii=False)
`);
      return py;
    })();
    return pyReady;
  }

  async function handle(path, init) {
    if (path.startsWith("status")) {
      initPython(); // прогріваємо Python у фоні
      return json({ ai: { available: false, model: "офлайн-шаблон (браузер)" } });
    }
    if (path.startsWith("demo")) {
      const name = path.includes("clean") ? "clean_logs.log" : "demo_logs.log";
      const text = await (await realFetch("data/" + name)).text();
      return json({ name, text });
    }
    if (path.startsWith("analyze")) {
      try {
        const body = JSON.parse((init && init.body) || "{}");
        const py = await initPython();
        py.globals.set("pu1se_text", body.text || "");
        const out = py.runPython("pu1se_analyze(pu1se_text)");
        return new Response(out, { headers: { "Content-Type": "application/json" } });
      } catch (e) {
        return json({ error: "Python у браузері: " + (e.message || e) });
      }
    }
    return json({ error: "not found" });
  }

  window.fetch = async function (input, init) {
    const url = typeof input === "string" ? input : (input instanceof URL ? input.href : input.url);
    const m = url.match(/(?:^|\/)api\/(.*)$/);
    if (!m || new URL(url, location.href).origin !== location.origin) return realFetch(input, init);
    if ((await detect()) === "server") return realFetch(input, init);
    return handle(m[1], init);
  };
})();

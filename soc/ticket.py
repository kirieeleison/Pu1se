"""Генерація драфту інцидент-тікета: Claude API (якщо є ключ) або офлайн-шаблон."""
import json
import os
import urllib.request
from pathlib import Path

API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-5-5"
PRIORITY_UA = {"Critical": "КРИТИЧНИЙ", "High": "ВИСОКИЙ", "Medium": "СЕРЕДНІЙ", "Low": "НИЗЬКИЙ"}


def _load_env():
    env = Path(__file__).resolve().parent.parent / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_env()


def ai_status():
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    return {"available": bool(key), "model": os.environ.get("PU1SE_MODEL", DEFAULT_MODEL)}


def rule_based_ticket(inc):
    lines = [
        f"# {inc['id']}: {inc['title']}",
        "",
        f"**Пріоритет:** {PRIORITY_UA.get(inc['priority'], inc['priority'])} ({inc['score']}/100)  ",
        f"**Період:** {inc['start']} — {inc['end']}  ",
        f"**Джерело атаки:** {', '.join(inc['attacker_ips']) or '—'}  ",
        f"**Скомпрометовані акаунти:** {', '.join(inc['users']) or '—'}",
        "",
        "## Що сталося",
        inc["summary"],
        "",
        "## Хронологія (MITRE ATT&CK)",
    ]
    for i, s in enumerate(inc["stages"], 1):
        lines.append(f"{i}. **{s['time']}** — {s['tactic_ua']} · `{s['technique_id']}` {s['technique']}: {s['description']}")
    lines += ["", "## Уражені вузли"]
    for h in inc["hosts"]:
        lines.append(f"- **{h['host']}** {('(' + h['ip'] + ')') if h.get('ip') else ''} — {h['role']}{' ⚠️ критичний актив' if h.get('critical') else ''}")
    lines += ["", "## Кроки реагування для чергового адміністратора"]
    for i, r in enumerate(inc["recommendations"], 1):
        lines.append(f"{i}. {r}")
    return "\n".join(lines)


PROMPT = """Ти — досвідчений аналітик SOC L2. Нижче — інцидент, який автоматично скорелювала система Pu1se з сирих логів \
(JSON з етапами атаки, техніками MITRE ATT&CK, хостами та прикладами сирих подій).

Напиши драфт інцидент-тікета УКРАЇНСЬКОЮ мовою у форматі Markdown для чергового адміністратора. Структура:
# <ID>: <коротка назва>
**Пріоритет**, **Період**, **Джерело атаки**, **Скомпрометовані акаунти** (кожне з нового рядка)
## Що сталося — 3-5 речень простою мовою, без води
## Хронологія (MITRE ATT&CK) — нумерований список: час — тактика · техніка (ID) — що саме сталося
## Уражені вузли — список з ролями, познач критичні активи
## Кроки реагування — нумерований список конкретних дій у порядку пріоритету (спершу локалізація, потім очищення, потім відновлення)
## Що перевірити додатково — 2-3 пункти (гіпотези, які варто підтвердити)

Не вигадуй хостів, IP чи подій, яких немає в даних. Відповідай лише текстом тікета.

Дані інциденту:
"""


def llm_ticket(inc, timeout=45):
    st = ai_status()
    if not st["available"]:
        return None, "Ключ ANTHROPIC_API_KEY не задано"
    body = {
        "model": st["model"],
        "max_tokens": 2000,
        "messages": [{"role": "user", "content": PROMPT + json.dumps(inc, ensure_ascii=False, indent=1)}],
    }
    req = urllib.request.Request(API_URL, data=json.dumps(body).encode(), method="POST", headers={
        "x-api-key": os.environ["ANTHROPIC_API_KEY"],
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
        text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text").strip()
        return (text or None), (None if text else "Порожня відповідь моделі")
    except Exception as e:  # мережа, ліміти, неправильний ключ — падаємо на офлайн-шаблон
        return None, f"{type(e).__name__}: {e}"


def make_ticket(inc, use_ai=True):
    if use_ai and inc["priority"] != "Low":
        text, err = llm_ticket(inc)
        if text:
            return {"markdown": text, "engine": f"Claude ({ai_status()['model']})", "error": None}
        return {"markdown": rule_based_ticket(inc), "engine": "Офлайн-шаблон", "error": err}
    return {"markdown": rule_based_ticket(inc), "engine": "Офлайн-шаблон", "error": None}

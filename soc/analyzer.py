"""Фільтрація шуму, кореляція подій в інциденти, мапінг на MITRE ATT&CK."""
import time
from collections import defaultdict
from datetime import timedelta

from .parser import parse_logs

# ---------- Налаштування (в реальному SOC беруться з CMDB / allowlist) ----------
SERVICE_ACCOUNTS = {"svc_backup", "system", "local service", "network service"}
ADMIN_PREFIXES = ("adm.",)                   # іменні адмін-акаунти — легальні спец. привілеї
KNOWN_SCANNERS = {"10.0.9.9"}               # внутрішній сканер вразливостей
CRITICAL_ASSETS = ("DC", "SQL", "FILE")     # підрядки в імені хоста
PRIVILEGED_GROUPS = ("domain admins", "enterprise admins", "administrators", "schema admins")

BRUTE_MIN_FAILS = 10
BRUTE_WINDOW = timedelta(minutes=10)
SUCCESS_AFTER_BRUTE = timedelta(minutes=60)
CHAIN_WINDOW = timedelta(hours=6)

MITRE = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1133": ("External Remote Services", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1078.002": ("Valid Accounts: Domain Accounts", "Privilege Escalation"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1548.003": ("Abuse Elevation Control: Sudo", "Privilege Escalation"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
    "T1569.002": ("System Services: Service Execution", "Execution"),
    "T1570": ("Lateral Tool Transfer (PsExec)", "Lateral Movement"),
}
TACTIC_ORDER = ["Credential Access", "Initial Access", "Privilege Escalation", "Persistence", "Execution", "Lateral Movement"]
TACTIC_UA = {
    "Credential Access": "Доступ до облікових даних",
    "Initial Access": "Початковий доступ",
    "Privilege Escalation": "Підвищення привілеїв",
    "Persistence": "Закріплення",
    "Execution": "Виконання",
    "Lateral Movement": "Горизонтальне переміщення",
}

# Що SIEM без кореляції підняв би як алерт (кожна подія = окремий алерт)
NAIVE_ALERT_KINDS = {"logon_fail", "special_priv", "group_add", "service_install", "fw_deny",
                     "waf_block", "ids_alert", "edr_alert", "sudo"}


def _is_naive_alert(e):
    if e.kind in NAIVE_ALERT_KINDS:
        return True
    if e.kind == "logon_ok" and e.logon_type in ("3", "10") and e.src_ip and not e.src_ip.startswith("127."):
        return True  # мережевий/RDP вхід
    if e.kind == "process" and any(x in e.detail.lower() for x in ("psexec", "net group", "net localgroup", "mimikatz")):
        return True
    return False


def _is_internal(ip):
    return ip.startswith(("10.", "192.168.", "172.16.", "127.")) or ip in ("", "-")


def _crit(host):
    return any(c in host.upper() for c in CRITICAL_ASSETS)


def analyze(text):
    t_start = time.perf_counter()
    events, unparsed = parse_logs(text)
    alerts = [e for e in events if _is_naive_alert(e)]
    alert_ids = {id(e) for e in alerts}

    host_ip = {}
    for e in events:
        if e.host_ip and e.host_ip != "-":
            host_ip[e.host] = e.host_ip
    ip_host = {v: k for k, v in host_ip.items()}

    used = set()           # id(event) -> вже пояснено інцидентом
    noise = defaultdict(list)  # причина -> події

    # ---------- 1. Пошук brute force ----------
    fails = defaultdict(list)
    for e in events:
        if e.kind == "logon_fail" and e.src_ip:
            fails[(e.src_ip, e.host)].append(e)
    brute = []
    for (ip, host), evs in fails.items():
        evs.sort(key=lambda x: x.ts)
        j = 0
        for i in range(len(evs)):
            while evs[i].ts - evs[j].ts > BRUTE_WINDOW:
                j += 1
            if i - j + 1 >= BRUTE_MIN_FAILS:
                brute.append({"ip": ip, "host": host, "events": evs})
                break

    incidents = []
    failed_brute = defaultdict(list)

    for b in brute:
        ip, host, fevs = b["ip"], b["host"], b["events"]
        first, last = fevs[0].ts, fevs[-1].ts
        success = next((e for e in events if e.kind == "logon_ok" and e.src_ip == ip and e.host == host
                        and first <= e.ts <= last + SUCCESS_AFTER_BRUTE), None)
        if not success:
            failed_brute[host].append(b)
            continue
        incidents.append(_build_chain(events, b, success, host_ip, ip_host, used))

    # ---------- 2. Невдалий brute force -> один low-інцидент на хост ----------
    for host, bs in failed_brute.items():
        evs = [e for b in bs for e in b["events"]]
        for e in evs:
            used.add(id(e))
        ips = sorted({b["ip"] for b in bs})
        incidents.append({
            "id": f"INC-{len(incidents) + 1:03d}",
            "title": f"Невдалий brute force на {host} з {len(ips)} IP",
            "priority": "Low", "score": 20,
            "summary": f"{len(evs)} невдалих спроб входу з {len(ips)} зовнішніх адрес. Успішних входів немає — атака не вдалася.",
            "hosts": [{"host": host, "role": "ціль", "critical": _crit(host)}],
            "users": [], "attacker_ips": ips,
            "start": min(e.ts for e in evs).strftime("%Y-%m-%d %H:%M:%S"),
            "end": max(e.ts for e in evs).strftime("%Y-%m-%d %H:%M:%S"),
            "stages": [_stage("T1110.001", evs, f"{len(evs)} невдалих спроб ({', '.join(ips)})")],
            "event_count": len(evs),
            "recommendations": [f"Заблокувати IP {', '.join(ips)} на периметрі", f"Перевірити, що на {host} вимкнено вхід по паролю (лише ключі)", "Увімкнути fail2ban / rate-limit"],
        })

    # ---------- 3. Фільтр шуму з поясненнями ----------
    by_key = defaultdict(list)
    for e in alerts:
        if id(e) in used:
            continue
        if e.kind == "special_priv" and (e.user in SERVICE_ACCOUNTS or e.user.startswith(ADMIN_PREFIXES)):
            noise["Легальні привілеї сервісних/адмін-акаунтів (allowlist)"].append(e)
        elif e.kind == "ids_alert" and e.src_ip in KNOWN_SCANNERS:
            noise["Внутрішній сканер вразливостей (allowlist)"].append(e)
        elif e.kind in ("fw_deny", "waf_block"):
            noise["Заблоковано периметром (Firewall/WAF) — загрози немає"].append(e)
        elif e.kind == "edr_alert":
            by_key[(e.host, e.detail, e.extra.get("file", ""))].append(e)
        elif e.kind == "logon_fail" and _is_internal(e.src_ip):
            noise["Поодинокі помилки пароля користувачів (далі успішний вхід)"].append(e)
        elif e.kind == "logon_fail":
            noise["Поодинокі зовнішні невдалі входи"].append(e)
        elif e.kind == "logon_ok":
            noise["Звичайні мережеві входи між робочими станціями"].append(e)
        else:
            noise["Інші низькоризикові події"].append(e)
    for (host, det, _f), evs in by_key.items():
        quarantined = all(e.extra.get("action") == "quarantined" for e in evs)
        if len(evs) > 1:
            noise[f"Дублікати алерту EDR «{det}» на {host}" + (" (файл у карантині)" if quarantined else "")].extend(evs)
        else:
            noise["Інші низькоризикові події"].extend(evs)

    incidents.sort(key=lambda i: -i["score"])
    for n, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{n:03d}"

    explained = sum(1 for e in alerts if id(e) in used)
    elapsed = time.perf_counter() - t_start
    return {
        "metrics": {
            "total_lines": len(text.splitlines()),
            "parsed_events": len(events),
            "unparsed_lines": unparsed,
            "raw_alerts": len(alerts),
            "noise_alerts": len(alerts) - explained,
            "incident_alerts": explained,
            "incidents": len(incidents),
            "critical_incidents": sum(1 for i in incidents if i["priority"] in ("Critical", "High")),
            "noise_percent": round(100 * (len(alerts) - explained) / max(1, len(alerts)), 1),
            "analysis_seconds": round(elapsed, 3),
        },
        "noise": sorted([{"reason": r, "count": len(v), "example": v[0].raw} for r, v in noise.items()], key=lambda x: -x["count"]),
        "incidents": incidents,
    }


def _stage(tid, evs, desc):
    name, tactic = MITRE[tid]
    evs = sorted(evs, key=lambda e: e.ts)
    return {
        "technique_id": tid, "technique": name, "tactic": tactic, "tactic_ua": TACTIC_UA[tactic],
        "description": desc, "count": len(evs),
        "time": evs[0].ts.strftime("%Y-%m-%d %H:%M:%S"),
        "hosts": sorted({e.host for e in evs}),
        "evidence": [e.raw for e in evs[:3]] + ([f"... ще {len(evs) - 3} подій"] if len(evs) > 3 else []),
    }


def _build_chain(events, brute, success, host_ip, ip_host, used):
    ip, entry_host, fevs = brute["ip"], brute["host"], brute["events"]
    user = success.user
    t0 = success.ts
    window = [e for e in events if t0 <= e.ts <= t0 + CHAIN_WINDOW]
    stages = []
    for e in fevs + [success]:
        used.add(id(e))
    stages.append(_stage("T1110.001", fevs, f"{len(fevs)} невдалих спроб входу з {ip} на {entry_host} за {int((fevs[-1].ts - fevs[0].ts).total_seconds() // 60) + 1} хв"))
    proto = "SSH" if success.logon_type == "ssh" else ("RDP" if success.logon_type == "10" else "мережевий вхід")
    stages.append(_stage("T1133", [success], f"Успішний вхід по {proto} акаунтом «{user}» з зовнішньої IP {ip}"))
    stages[-1]["technique_id"] = "T1133 / T1078"
    stages[-1]["technique"] = "External Remote Services + Valid Accounts"

    compromised = {entry_host: {"host": entry_host, "role": "точка входу", "critical": _crit(entry_host), "time": t0}}
    # BFS по горизонтальному переміщенню
    priv, groups, procs, lateral, services, sudo = [], [], [], [], [], []
    frontier = [entry_host]
    while frontier:
        h = frontier.pop(0)
        hip = host_ip.get(h, "")
        for e in window:
            if e.kind == "logon_ok" and e.logon_type == "3" and e.user == user and hip and e.src_ip == hip and e.host not in compromised:
                lateral.append(e)
                compromised[e.host] = {"host": e.host, "role": f"lateral movement з {h}", "critical": _crit(e.host), "time": e.ts}
                frontier.append(e.host)
    hosts = set(compromised)
    for e in window:
        if e.kind == "special_priv" and e.user == user and e.host in hosts:
            priv.append(e)
        elif e.kind == "group_add" and (e.user == user or user in e.detail.lower()):
            groups.append(e)
            if e.host not in compromised:
                compromised[e.host] = {"host": e.host, "role": "змінено привілейовану групу", "critical": _crit(e.host), "time": e.ts}
        elif e.kind == "process" and e.user == user and e.host in hosts:
            procs.append(e)
        elif e.kind == "service_install" and e.host in hosts and ("psexe" in e.detail.lower() or e.user == user):
            services.append(e)
        elif e.kind == "sudo" and e.user == user and e.host in hosts:
            sudo.append(e)
    for e in priv + groups + procs + lateral + services + sudo:
        used.add(id(e))

    score = 40
    if priv or groups or sudo:
        score += 20
    if priv:
        stages.append(_stage("T1078.002", priv, f"Акаунту «{user}» видано спеціальні привілеї (4672) на {len({e.host for e in priv})} хостах"))
    if sudo:
        stages.append(_stage("T1548.003", sudo, f"«{user}» виконав команди через sudo"))
    priv_group = any(g in e.detail.lower() for e in groups for g in PRIVILEGED_GROUPS)
    if groups:
        stages.append(_stage("T1098", groups + [p for p in procs if "net " in p.detail.lower()],
                             f"Додано до привілейованої групи: {groups[0].detail}" + (f" (дублікатів: {len(groups) - 1})" if len(groups) > 1 else "")))
    if priv_group:
        score += 15
    psexec = [p for p in procs if "psexec" in p.detail.lower()]
    if services:
        stages.append(_stage("T1569.002", services + psexec, f"Встановлено службу PSEXESVC на {len({e.host for e in services})} хостах (віддалене виконання команд)"))
    if lateral:
        score += 20
        stages.append(_stage("T1021.002", lateral, f"Мережеві входи (LogonType 3) акаунтом «{user}» з {entry_host} на: {', '.join(sorted({e.host for e in lateral}))}"))
    if any(h["critical"] for h in compromised.values()):
        score += 10
    score = min(score, 100)
    priority = "Critical" if score >= 80 else "High" if score >= 60 else "Medium"
    stages.sort(key=lambda s: (s["time"], TACTIC_ORDER.index(s["tactic"])))

    all_ev = fevs + [success] + priv + groups + procs + lateral + services + sudo
    host_list = sorted(compromised.values(), key=lambda h: h["time"])
    for h in host_list:
        h["time"] = h["time"].strftime("%Y-%m-%d %H:%M:%S")
        h["ip"] = host_ip.get(h["host"], "")
    recs = [
        f"Негайно ізолювати від мережі: {', '.join(h['host'] for h in host_list)}",
        f"Заблокувати акаунт «{user}» і скинути його пароль; завершити всі активні сесії",
        f"Заблокувати IP {ip} на периметрі (Firewall)",
    ]
    if groups:
        recs.append(f"Видалити «{user}» з групи {groups[0].extra.get('Group', 'привілейованої групи')} та перевірити інші зміни груп у AD")
    if services:
        recs.append("Видалити службу PSEXESVC та перевірити хости на інші артефакти (нові служби, задачі планувальника)")
    recs += [
        "Двічі скинути пароль KRBTGT, якщо підтверджено доступ до контролера домену" if any("DC" in h["host"].upper() for h in host_list) else "Перевірити журнали інших хостів на вхід цим акаунтом",
        f"Закрити RDP/SSH з інтернету на {entry_host}, увімкнути MFA та VPN-доступ",
        "Зберегти журнали та образи дисків для форензики, повідомити керівника SOC",
    ]
    return {
        "id": "",
        "title": f"Компрометація {entry_host} → {'захоплення домену' if priv_group else 'розповсюдження в мережі' if lateral else 'підвищення привілеїв' if (priv or sudo) else 'закріплення на хості'} (акаунт {user})",
        "priority": priority, "score": score,
        "summary": f"Зловмисник з {ip} підібрав пароль до «{user}» на {entry_host}, "
                   + ("підвищив привілеї, " if (priv or groups) else "")
                   + (f"перемістився на хости {', '.join(sorted({e.host for e in lateral}))}" if lateral else "закріпився на хості") + ".",
        "hosts": host_list, "users": [user], "attacker_ips": [ip],
        "start": fevs[0].ts.strftime("%Y-%m-%d %H:%M:%S"),
        "end": max(e.ts for e in all_ev).strftime("%Y-%m-%d %H:%M:%S"),
        "stages": stages, "event_count": len(all_ev), "recommendations": recs,
    }

"""Генератор демо-логів для Pu1se.

Створює data/demo_logs.log: ~1500 рядків Syslog / Windows Event / Firewall / WAF / EDR,
серед яких захований ОДИН справжній ланцюжок атаки:
  RDP brute force -> успішний вхід -> підвищення привілеїв (4672, 4728) -> lateral movement (4624 type 3, PsExec).
Решта — шум: нормальні входи, помилки паролів, сканер вразливостей, дублікати алертів антивіруса тощо.

Також створює data/clean_logs.log — той самий шум без атаки (для порівняння на демо).

Запуск: python generate_logs.py
"""
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
START = datetime(2026, 12, 10, 22, 0, 0)

ATTACKER_IP = "185.220.101.45"
HOSTS = {
    "DC-01": "10.0.0.10",
    "FILE-SRV-02": "10.0.0.20",
    "JUMP-01": "10.0.1.15",
    "WS-FIN-07": "10.0.2.37",
    "WS-HR-03": "10.0.2.41",
    "WS-DEV-11": "10.0.2.55",
    "SQL-01": "10.0.0.30",
}
LINUX = {"web-01": "10.0.3.10", "bastion-01": "10.0.3.5", "db-linux-02": "10.0.3.20"}
USERS = ["o.kovalenko", "i.petrenko", "m.shevchenko", "a.bondar", "d.melnyk", "t.kravets", "j.smith"]
SCANNER_IP = "10.0.9.9"  # легальний внутрішній сканер вразливостей
NOISE_EXT_IPS = ["45.155.205.12", "91.240.118.7", "194.26.29.113", "162.142.125.9", "80.82.77.33"]


def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def syslog_ts(dt):
    return dt.strftime("%b %d %H:%M:%S")


def win(dt, host, eid, **kw):
    fields = " ".join(f'{k}="{str(v).replace(chr(34), chr(92) + chr(34))}"' if " " in str(v) else f"{k}={v}" for k, v in kw.items())
    return (dt, f"{ts(dt)} WinEventLog host={host} HostIp={HOSTS.get(host, '-')} EventID={eid} {fields}")


lines = []


def add(item):
    lines.append(item)


def rand_time(start_h=0.0, end_h=8.0):
    return START + timedelta(seconds=random.randint(int(start_h * 3600), int(end_h * 3600)))


# ---------------- ШУМ ----------------
def noise():
    # Нормальні інтерактивні та мережеві входи + виходи
    for _ in range(260):
        dt = rand_time()
        u = random.choice(USERS[:-1])
        h = random.choice(["WS-FIN-07", "WS-HR-03", "WS-DEV-11", "FILE-SRV-02", "SQL-01"])
        lt = random.choice([2, 3, 3, 11])
        src = random.choice(list(HOSTS.values())[3:]) if lt == 3 else "127.0.0.1"
        add(win(dt, h, 4624, LogonType=lt, TargetUser=u, SourceIp=src, Process="User32"))
        add(win(dt + timedelta(minutes=random.randint(5, 90)), h, 4634, LogonType=lt, TargetUser=u))
    # Поодинокі помилки пароля (користувач помилився -> потім увійшов)
    for _ in range(45):
        dt = rand_time()
        u = random.choice(USERS[:-1])
        h = random.choice(["WS-FIN-07", "WS-HR-03", "WS-DEV-11"])
        add(win(dt, h, 4625, LogonType=2, TargetUser=u, SourceIp="127.0.0.1", Status="0xC000006A"))
        add(win(dt + timedelta(seconds=20), h, 4624, LogonType=2, TargetUser=u, SourceIp="127.0.0.1", Process="User32"))
    # Сервісний акаунт резервного копіювання — легальні спец. привілеї щогодини
    for i in range(9):
        dt = START + timedelta(hours=i, minutes=5)
        add(win(dt, "FILE-SRV-02", 4624, LogonType=5, TargetUser="svc_backup", SourceIp="-", Process="Advapi"))
        add(win(dt, "FILE-SRV-02", 4672, SubjectUser="svc_backup", Privileges="SeBackupPrivilege,SeRestorePrivilege"))
    # Адмін легально заходить на DC (вдень би, але нічна зміна)
    for i in range(4):
        dt = rand_time(0, 8)
        add(win(dt, "DC-01", 4624, LogonType=10, TargetUser="adm.kovalenko", SourceIp="10.0.2.37", Process="User32"))
        add(win(dt, "DC-01", 4672, SubjectUser="adm.kovalenko", Privileges="SeDebugPrivilege,SeTakeOwnershipPrivilege"))
    # Linux cron / systemd / нормальні SSH
    for _ in range(170):
        dt = rand_time()
        h = random.choice(list(LINUX))
        pid = random.randint(1000, 30000)
        kind = random.random()
        if kind < 0.4:
            add((dt, f"{syslog_ts(dt)} {h} CRON[{pid}]: (root) CMD (/usr/local/bin/healthcheck.sh)"))
        elif kind < 0.7:
            add((dt, f"{syslog_ts(dt)} {h} systemd[1]: Started Session {random.randint(100,999)} of user deploy."))
        else:
            add((dt, f"{syslog_ts(dt)} {h} sshd[{pid}]: Accepted publickey for deploy from 10.0.3.5 port {random.randint(40000,60000)} ssh2"))
    # Інтернет-боти брутфорсять SSH на web-01 — НЕВДАЛО (типовий фон, не інцидент)
    for ip in NOISE_EXT_IPS:
        base = rand_time(0, 7.5)
        for k in range(random.randint(6, 14)):
            dt = base + timedelta(seconds=k * random.randint(2, 8))
            user = random.choice(["root", "admin", "test", "oracle", "ubuntu", "pi"])
            pid = random.randint(1000, 30000)
            if user == "root":
                add((dt, f"{syslog_ts(dt)} web-01 sshd[{pid}]: Failed password for root from {ip} port {random.randint(30000,60000)} ssh2"))
            else:
                add((dt, f"{syslog_ts(dt)} web-01 sshd[{pid}]: Failed password for invalid user {user} from {ip} port {random.randint(30000,60000)} ssh2"))
    # Firewall: блокування сканувань ззовні
    for _ in range(190):
        dt = rand_time()
        src = random.choice(NOISE_EXT_IPS + ["103.77.192.4", "222.186.15.62"])
        add((dt, f"{ts(dt)} Firewall host=fw-edge-01 action=DENY src={src} dst=203.0.113.10 dport={random.choice([22,23,445,3389,1433,8080])} proto=tcp"))
    # Внутрішній сканер вразливостей — генерує купу алертів, але легальний
    for _ in range(70):
        dt = rand_time(1, 2)
        dst = random.choice(list(HOSTS.values()))
        add((dt, f"{ts(dt)} IDS host=ids-01 alert=\"Port scan detected\" severity=medium src={SCANNER_IP} dst={dst}"))
    # WAF: блокує типові веб-атаки ботів
    for _ in range(80):
        dt = rand_time()
        src = random.choice(NOISE_EXT_IPS)
        rule = random.choice(["SQLi attempt", "XSS attempt", "Path traversal", "Scanner User-Agent"])
        add((dt, f"{ts(dt)} WAF host=waf-01 action=BLOCK rule=\"{rule}\" src={src} uri=/login.php"))
    # EDR/AV: один і той самий тестовий файл EICAR — дублікати
    base = rand_time(3, 4)
    for k in range(40):
        dt = base + timedelta(minutes=k * 2)
        add((dt, f"{ts(dt)} EDR host=WS-DEV-11 alert=\"Malware detected: EICAR-Test-File\" action=quarantined severity=high file=C:\\Users\\a.bondar\\Downloads\\eicar.com"))
    # VPN: нормальні підключення
    for _ in range(50):
        dt = rand_time()
        u = random.choice(USERS[:-1])
        add((dt, f"{ts(dt)} VPN host=vpn-gw-01 event=connect user={u} src=176.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)} result=success"))


# ---------------- АТАКА ----------------
def attack():
    t0 = START + timedelta(hours=2, minutes=13)
    # 1. RDP brute force на JUMP-01 (виставлений назовні) — 84 спроби за ~7 хв
    users = ["administrator", "admin", "j.smith", "backup", "j.smith", "user"]
    for k in range(84):
        dt = t0 + timedelta(seconds=k * 5)
        add(win(dt, "JUMP-01", 4625, LogonType=10, TargetUser=random.choice(users), SourceIp=ATTACKER_IP, Status="0xC000006A"))
    # 2. Успішний вхід зламаним акаунтом
    t1 = t0 + timedelta(seconds=84 * 5 + 12)
    add(win(t1, "JUMP-01", 4624, LogonType=10, TargetUser="j.smith", SourceIp=ATTACKER_IP, Process="User32"))
    # 3. Підвищення привілеїв
    t2 = t1 + timedelta(minutes=3)
    add(win(t2, "JUMP-01", 4672, SubjectUser="j.smith", Privileges="SeDebugPrivilege,SeImpersonatePrivilege"))
    add(win(t2 + timedelta(seconds=40), "JUMP-01", 4688, SubjectUser="j.smith", NewProcess="C:\\Windows\\System32\\net.exe", CommandLine='net group "Domain Admins" j.smith /add /domain'))
    add(win(t2 + timedelta(seconds=42), "DC-01", 4728, SubjectUser="j.smith", MemberName="j.smith", Group="Domain Admins"))
    # 4. Lateral movement через PsExec
    t3 = t2 + timedelta(minutes=6)
    add(win(t3, "JUMP-01", 4688, SubjectUser="j.smith", NewProcess="C:\\Tools\\PsExec64.exe", CommandLine="PsExec64.exe \\\\FILE-SRV-02 -s cmd.exe"))
    for i, target in enumerate(["FILE-SRV-02", "SQL-01", "DC-01"]):
        dt = t3 + timedelta(minutes=i * 4, seconds=5)
        add(win(dt, target, 4624, LogonType=3, TargetUser="j.smith", SourceIp=HOSTS["JUMP-01"], Process="NtLmSsp"))
        add(win(dt + timedelta(seconds=2), target, 4672, SubjectUser="j.smith", Privileges="SeDebugPrivilege,SeBackupPrivilege"))
        add(win(dt + timedelta(seconds=4), target, 7045, ServiceName="PSEXESVC", ImagePath="%SystemRoot%\\PSEXESVC.exe", SubjectUser="j.smith"))
    # Дублікати: SIEM двічі прислав той самий 4728
    add(win(t2 + timedelta(seconds=42), "DC-01", 4728, SubjectUser="j.smith", MemberName="j.smith", Group="Domain Admins"))


def main():
    noise()
    data = list(lines)
    lines.clear()
    attack()
    attack_lines = list(lines)
    out = Path(__file__).parent / "data"
    out.mkdir(exist_ok=True)
    full = sorted(data + attack_lines, key=lambda x: x[0])
    clean = sorted(data, key=lambda x: x[0])
    (out / "demo_logs.log").write_text("\n".join(l for _, l in full) + "\n", encoding="utf-8")
    (out / "clean_logs.log").write_text("\n".join(l for _, l in clean) + "\n", encoding="utf-8")
    print(f"demo_logs.log: {len(full)} рядків (з них {len(attack_lines)} — атака)")
    print(f"clean_logs.log: {len(clean)} рядків (без атаки)")


if __name__ == "__main__":
    main()

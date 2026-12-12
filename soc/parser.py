"""Парсинг сирих логів у спільну схему (Event)."""
import json
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime

KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z?\s+(\S+)\s*(.*)$")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([\w\-/\.]+)(?:\[(\d+)\])?:\s*(.*)$")
SSH_FAIL_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
SSH_OK_RE = re.compile(r"Accepted (\w+) for (\S+) from (\S+)")
SUDO_RE = re.compile(r"^\s*(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$")


@dataclass
class Event:
    line_no: int
    ts: datetime
    source: str          # WinEventLog | syslog | Firewall | WAF | IDS | EDR | VPN | json
    host: str
    kind: str            # logon_fail, logon_ok, special_priv, group_add, process, service_install, fw_deny, waf_block, ids_alert, edr_alert, vpn, logoff, other
    event_id: str = ""
    user: str = ""
    src_ip: str = ""
    host_ip: str = ""
    logon_type: str = ""
    detail: str = ""
    raw: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        d = asdict(self)
        d["ts"] = self.ts.strftime("%Y-%m-%d %H:%M:%S")
        return d


def _unq(v):
    if v.startswith('"') and v.endswith('"'):
        v = v[1:-1].replace('\\"', '"')
    return v


WIN_KIND = {
    "4625": "logon_fail", "4624": "logon_ok", "4634": "logoff", "4672": "special_priv",
    "4728": "group_add", "4732": "group_add", "4756": "group_add", "4688": "process",
    "7045": "service_install", "4720": "user_created",
}


def _win_event(line_no, dt, kv, raw, source="WinEventLog"):
    eid = str(kv.get("EventID", kv.get("event_id", kv.get("EventCode", ""))))
    kind = WIN_KIND.get(eid, "other")
    user = kv.get("TargetUser") or kv.get("TargetUserName") or kv.get("SubjectUser") or kv.get("SubjectUserName") or ""
    if kind in ("special_priv", "group_add", "process", "service_install"):
        user = kv.get("SubjectUser") or kv.get("SubjectUserName") or user
    detail = ""
    if kind == "group_add":
        detail = f"{kv.get('MemberName', '?')} → група «{kv.get('Group', kv.get('TargetUserName', '?'))}»"
    elif kind == "process":
        detail = kv.get("CommandLine") or kv.get("NewProcess", "")
    elif kind == "service_install":
        detail = f"служба {kv.get('ServiceName', '?')} ({kv.get('ImagePath', '')})"
    elif kind == "special_priv":
        detail = kv.get("Privileges", "")
    return Event(
        line_no=line_no, ts=dt, source=source, host=kv.get("host") or kv.get("Computer", "?"), kind=kind,
        event_id=eid, user=user.lower(), src_ip=kv.get("SourceIp") or kv.get("IpAddress", "") or "",
        host_ip=kv.get("HostIp", ""), logon_type=str(kv.get("LogonType", "")), detail=detail, raw=raw, extra=kv,
    )


def parse_line(line_no, line, default_year):
    raw = line.rstrip("\n")
    s = raw.strip()
    if not s:
        return None
    # JSON (наприклад, експорт з Winlogbeat / SIEM)
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            t = obj.get("TimeCreated") or obj.get("@timestamp") or obj.get("timestamp")
            dt = datetime.fromisoformat(str(t).replace("Z", "").split(".")[0])
            kv = {k: str(v) for k, v in obj.items()}
            return _win_event(line_no, dt, kv, raw, source="json")
        except Exception:
            return None
    m = ISO_RE.match(s)
    if m:
        try:
            dt = datetime.fromisoformat(m.group(1))
        except ValueError:
            return None  # некоректна дата — рахуємо як нерозпізнаний рядок
        source, rest = m.group(2), m.group(3)
        kv = {k: _unq(v) for k, v in KV_RE.findall(rest)}
        if source in ("WinEventLog", "Security", "Windows"):
            return _win_event(line_no, dt, kv, raw)
        kind = {"Firewall": "fw_deny" if kv.get("action", "").upper() in ("DENY", "DROP", "BLOCK") else "fw_allow",
                "WAF": "waf_block", "IDS": "ids_alert", "EDR": "edr_alert", "VPN": "vpn"}.get(source, "other")
        return Event(line_no=line_no, ts=dt, source=source, host=kv.get("host", "?"), kind=kind,
                     user=kv.get("user", "").lower(), src_ip=kv.get("src", ""),
                     detail=kv.get("alert") or kv.get("rule") or kv.get("event", ""), raw=raw, extra=kv)
    m = SYSLOG_RE.match(s)
    if m:
        mon, day, tm, host, prog, _pid, msg = m.groups()
        try:
            dt = datetime.strptime(f"{default_year} {mon} {day} {tm}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        ev = Event(line_no=line_no, ts=dt, source="syslog", host=host, kind="other", detail=msg, raw=raw)
        if prog.startswith("sshd"):
            f = SSH_FAIL_RE.search(msg)
            o = SSH_OK_RE.search(msg)
            if f:
                ev.kind, ev.user, ev.src_ip, ev.logon_type = "logon_fail", f.group(1).lower(), f.group(2), "ssh"
            elif o:
                ev.kind, ev.user, ev.src_ip, ev.logon_type = "logon_ok", o.group(2).lower(), o.group(3), "ssh"
                ev.extra = {"method": o.group(1)}
        elif prog == "sudo":
            su = SUDO_RE.search(msg)
            if su:
                ev.kind, ev.user, ev.detail = "sudo", su.group(1).lower(), f"sudo {su.group(2)}: {su.group(3)}"
        return ev
    return None


def parse_logs(text):
    year_m = re.search(r"(\d{4})-\d{2}-\d{2}T", text)
    default_year = int(year_m.group(1)) if year_m else datetime.now().year
    events, bad = [], 0
    for i, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        ev = parse_line(i, line, default_year)
        if ev:
            events.append(ev)
        else:
            bad += 1
    events.sort(key=lambda e: e.ts)
    return events, bad

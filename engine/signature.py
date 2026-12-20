"""Signature layer: known agentic-offensive-framework indicators.

Rules:
  AOF_USER_AGENT        - User-Agent strings published by Elastic Security Labs for AOFs
  WEB_SHELL_DROP        - command lines that decode/echo payloads into web roots (certutil -decode, base64 -d, echo >)
  WEBSHELL_CHILD_PROCESS- web server (apache/nginx/w3wp/php-cgi) spawning a shell or certutil/powershell
  ENCODED_POWERSHELL    - powershell.exe with -enc/-e/-EncodedCommand or FromBase64String
  PERSISTENCE           - Run key / service creation / crontab / systemd unit pointing at user-writable paths
"""
from __future__ import annotations

import re
from urllib.parse import unquote_plus

from .attck import SEVERITY, techniques_for
from .models import Event, Finding

# Lower-cased regexes; matched against the lower-cased User-Agent.
AOF_UA_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ARTEX", re.compile(r"(^|\s)artex-[a-z0-9_.*/-]+")),
    ("ARTEX", re.compile(r"\bnorma/0\.4\b")),
    ("AntiFox", re.compile(r"\bantifox-[a-z0-9_.-]+")),
    ("ScopeWeaver", re.compile(r"\bscopeweaver\b")),
    ("CyberStrikeAI", re.compile(r"\bcyberstrikeai-[a-z0-9_.-]+")),
    ("HexStrike", re.compile(r"\bhexstrike-[a-z0-9_.-]+")),
]

_WEB_SERVER = re.compile(r"(apache2?|httpd|nginx|w3wp\.exe|php-cgi|php-fpm|tomcat|java\.exe|iisexpress)", re.I)
_SHELL = re.compile(r"(cmd\.exe|powershell(\.exe)?|pwsh(\.exe)?|/bin/(ba)?sh|sh$|certutil(\.exe)?|curl(\.exe)?|wget|bitsadmin(\.exe)?|mshta(\.exe)?)", re.I)
_SHELL_STRICT = re.compile(r"(cmd\.exe|powershell(\.exe)?|pwsh(\.exe)?|/bin/(?:ba|da|z)?sh|(?:^|/)sh$|certutil(\.exe)?|curl(\.exe)?|wget|bitsadmin(\.exe)?|mshta(\.exe)?)", re.I)

_CERTUTIL_DECODE = re.compile(r"certutil(?:\.exe)?\s+(?:-[a-z]+ )*-decode", re.I)
_BASE64_DECODE = re.compile(r"base64\s+(?:-d|--decode)\b", re.I)
_ECHO_TO_WEBROOT = re.compile(r"(echo|printf)\b[^|;&]*\|\s*(?:base64\s+-d\s*\|\s*)?(?:sudo\s+)?(?:tee\s+|cat\s*>\s*)?[^\s]*(?:/var/www|/usr/share/nginx|/srv/www|/var/www/html|wwwroot|/var/www/html/uploads)", re.I)
_ECHO_TO_FILE = re.compile(r"(echo|printf)\b[^|;&]*\|\s*base64\s+-d\s*>\s*\S+", re.I)

_PS_ENCODED = re.compile(r"powershell(?:\.exe)?\b[^\n]*\s-(?:e|en|enc|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\b", re.I)
_PS_FROMB64 = re.compile(r"FromBase64String\s*\(", re.I)

_SHELL_EXT = re.compile(r"\.(php\d?|phtml|jsp|jspx|aspx|ashx|asmx|cer|asa|cgi|pl)\b", re.I)
_UPLOAD_HINT = re.compile(r"(upload|file|write|save|import)", re.I)

_RUN_KEY = re.compile(r"\\currentversion\\run(once)?\\", re.I)
_SERVICE_CMD = re.compile(r"\b(sc(?:\.exe)?\s+create|New-Service\b|reg\s+add\s+.*\\services\\)", re.I)
_CRON_EDIT = re.compile(r"(/etc/cron|/var/spool/cron|crontab\s+-|\b(crontab\s+-\w*\s*\|)|>>\s*/etc/cron)", re.I)
_SYSTEMD = re.compile(r"(/etc/systemd/system/|systemctl\s+enable\s+|\.service\b.*(ExecStart|WantedBy))", re.I)
_SUSPICIOUS_PATH = re.compile(r"(/tmp/|/dev/shm/|/var/tmp/|/home/[^/\s]+/|\\users\\public\\|\\appdata\\|\\temp\\|\\programdata\\|\\windows\\temp\\)", re.I)
_PERSIST_HINT = re.compile(r"(artex|scope|antifox|backdoor|persist|update\.sh|agent)", re.I)


def _ev_dict(e: Event) -> dict:
    return {
        "ts": e.ts,
        "source": e.source,
        "kind": e.kind,
        "src_ip": e.src_ip,
        "dest_ip": e.dest_ip,
        "hostname": e.hostname,
        "user": e.user,
        "image": e.image,
        "cmdline": e.cmdline[:400],
        "target": e.target,
        "ua": e.ua[:200],
        "url": e.url[:300],
    }


def _decode_cmd(cmd: str) -> str:
    """Return cmd with URL/percent-encoded shell metacharacters decoded, for matching only."""
    try:
        return unquote_plus(cmd)
    except Exception:
        return cmd


def detect_signature(events: list[Event], host_ip_map: dict[str, str] | None = None) -> list[Finding]:
    """host_ip_map (asset inventory, hostname -> IP) lets endpoint findings carry the IP as a
    related indicator so the correlator merges them with the network findings for that IP."""
    ip_map = {k.lower(): v for k, v in (host_ip_map or {}).items() if k and v}

    def _host_related(e: Event, extra: list[str] | None = None) -> list[str]:
        rel = list(extra or [])
        ip = ip_map.get((e.hostname or "").lower())
        if ip and ip not in rel:
            rel.append(ip)
        return rel

    findings: list[Finding] = []
    for e in events:
        # ---- AOF User-Agent (HTTP request headers, any source)
        if e.ua:
            ua_l = e.ua.strip().lower()
            for family, pat in AOF_UA_PATTERNS:
                if pat.search(ua_l):
                    findings.append(
                        Finding(
                            rule="AOF_USER_AGENT",
                            ts=e.ts,
                            severity=SEVERITY["AOF_USER_AGENT"],
                            actor=e.src_ip or e.hostname or "unknown",
                            summary=f"{family} User-Agent seen from {e.src_ip or '?'} to {e.host or e.dest_ip or '?'}: {e.ua[:120]}",
                            techniques=techniques_for("AOF_USER_AGENT"),
                            evidence=[_ev_dict(e)],
                            layer="signature",
                            key=f"ua|{family}|{e.src_ip}",
                            related=[e.dest_ip, e.host] if e.host else [e.dest_ip],
                        )
                    )
                    break

        # ---- HTTP upload of a script/executable-extension file to an upload endpoint
        if e.kind in ("http", "access") and e.method == "POST" and e.url and _SHELL_EXT.search(e.url) and _UPLOAD_HINT.search(e.url):
            actor = e.src_ip or "unknown"
            findings.append(
                Finding(
                    rule="WEB_SHELL_DROP",
                    ts=e.ts,
                    severity=SEVERITY["WEB_SHELL_DROP"],
                    actor=actor,
                    summary=f"Script/executable extension uploaded via POST {e.url[:120]} from {actor}",
                    techniques=techniques_for("WEB_SHELL_DROP"),
                    evidence=[_ev_dict(e)],
                    layer="signature",
                    key=f"drop|upload|{actor}|{e.url[:80]}",
                    related=[e.dest_ip] if e.dest_ip else [],  # noqa: E501
                )
            )

        # ---- Suricata fileinfo: script/executable file transferred over HTTP
        if e.kind == "fileinfo" and e.details and _SHELL_EXT.search(e.details):
            actor = e.src_ip or "unknown"
            findings.append(
                Finding(
                    rule="WEB_SHELL_DROP",
                    ts=e.ts,
                    severity=SEVERITY["WEB_SHELL_DROP"],
                    actor=actor,
                    summary=f"Script/executable file transferred: {e.details[:120]} from {actor}",
                    techniques=techniques_for("WEB_SHELL_DROP"),
                    evidence=[_ev_dict(e)],
                    layer="signature",
                    key=f"drop|fileinfo|{actor}|{e.details[:80]}",
                    related=[e.dest_ip] if e.dest_ip else [],
                )
            )

        # ---- Web shell drop via process command line
        if e.kind == "process" and e.cmdline:
            cmd = _decode_cmd(e.cmdline)
            cmd_l = cmd.lower()
            is_web_parent = bool(_WEB_SERVER.search(e.parent or ""))
            drop = bool(_CERTUTIL_DECODE.search(cmd)) or bool(_BASE64_DECODE.search(cmd) and ("/var/www" in cmd_l or "wwwroot" in cmd_l or "uploads" in cmd_l or ".php" in cmd_l or ".jsp" in cmd_l or ".aspx" in cmd_l))
            drop = drop or bool(_ECHO_TO_WEBROOT.search(cmd)) or bool(_ECHO_TO_FILE.search(cmd) and re.search(r"\.(php|jsp|aspx|ashx|sh|py|pl)\b", cmd_l))
            if drop:
                actor = e.hostname or e.src_ip or "endpoint"
                findings.append(
                    Finding(
                        rule="WEB_SHELL_DROP",
                        ts=e.ts,
                        severity=SEVERITY["WEB_SHELL_DROP"],
                        actor=actor,
                        summary=f"Payload decode/write into web-accessible path by {e.image or 'process'} (parent {e.parent or '?'}) on {actor}",
                        techniques=techniques_for("WEB_SHELL_DROP"),
                        evidence=[_ev_dict(e)],
                        layer="signature",
                        key=f"drop|{actor}|{(e.target or e.cmdline)[:80]}",
                        related=_host_related(e, [e.target] if e.target else []),
                    )
                )

            # ---- web server spawning a shell / certutil
            if is_web_parent and (_SHELL_STRICT.search(e.image or "") or _SHELL_STRICT.search(cmd)):
                actor = e.hostname or "endpoint"
                findings.append(
                    Finding(
                        rule="WEBSHELL_CHILD_PROCESS",
                        ts=e.ts,
                        severity=SEVERITY["WEBSHELL_CHILD_PROCESS"],
                        actor=actor,
                        summary=f"Web server process {e.parent or '?'} spawned {e.image or '?'} on {actor}",
                        techniques=techniques_for("WEBSHELL_CHILD_PROCESS"),
                        evidence=[_ev_dict(e)],
                        layer="signature",
                        key=f"wschild|{actor}|{e.image}",
                        related=_host_related(e, [e.target] if e.target else []),
                    )
                )

            # ---- encoded PowerShell
            if _PS_ENCODED.search(cmd) or ("powershell" in (e.image or "").lower() and _PS_FROMB64.search(cmd)):
                actor = e.hostname or "endpoint"
                findings.append(
                    Finding(
                        rule="ENCODED_POWERSHELL",
                        ts=e.ts,
                        severity=SEVERITY["ENCODED_POWERSHELL"],
                        actor=actor,
                        summary=f"Encoded PowerShell executed on {actor}: {(e.image or 'powershell')}",
                        techniques=techniques_for("ENCODED_POWERSHELL"),
                        evidence=[_ev_dict(e)],
                        layer="signature",
                        key=f"psenc|{actor}|{e.cmdline[:60]}",
                        related=_host_related(e),
                    )
                )

            # ---- persistence via command line (sc create / New-Service / reg add Run / crontab / systemctl)
            persist = False
            if _SERVICE_CMD.search(cmd) or _CRON_EDIT.search(cmd) or (_SYSTEMD.search(cmd) and _SUSPICIOUS_PATH.search(cmd)):
                persist = True
            if _RUN_KEY.search(cmd) or ("reg" in cmd_l and "\\run" in cmd_l and "add" in cmd_l):
                persist = True
            if persist:
                actor = e.hostname or "endpoint"
                findings.append(
                    Finding(
                        rule="PERSISTENCE",
                        ts=e.ts,
                        severity=SEVERITY["PERSISTENCE"],
                        actor=actor,
                        summary=f"Persistence command on {actor}: {e.cmdline[:160]}",
                        techniques=techniques_for("PERSISTENCE"),
                        evidence=[_ev_dict(e)],
                        layer="signature",
                        key=f"persist|{actor}|{e.cmdline[:60]}",
                        related=_host_related(e),
                    )
                )

        # ---- registry Run key written (Sysmon 13)
        if e.kind == "registry" and e.target and _RUN_KEY.search(e.target):
            actor = e.hostname or "endpoint"
            findings.append(
                Finding(
                    rule="PERSISTENCE",
                    ts=e.ts,
                    severity=SEVERITY["PERSISTENCE"],
                    actor=actor,
                    summary=f"Run key written on {actor}: {e.target} = {e.details[:120]}",
                    techniques=techniques_for("PERSISTENCE"),
                    evidence=[_ev_dict(e)],
                    layer="signature",
                    key=f"persist|reg|{actor}|{e.target}",
                    related=_host_related(e),
                )
            )

        # ---- file create in systemd/cron dirs or suspicious systemd unit
        if e.kind == "filecreate" and e.target:
            tl = e.target.lower()
            if "/etc/systemd/system/" in tl or "/etc/cron" in tl or "/var/spool/cron" in tl:
                actor = e.hostname or "endpoint"
                findings.append(
                    Finding(
                        rule="PERSISTENCE",
                        ts=e.ts,
                        severity=SEVERITY["PERSISTENCE"],
                        actor=actor,
                        summary=f"Persistence file created on {actor}: {e.target}",
                        techniques=techniques_for("PERSISTENCE"),
                        evidence=[_ev_dict(e)],
                        layer="signature",
                        key=f"persist|file|{actor}|{e.target}",
                        related=_host_related(e, [e.target]),
                    )
                )
            elif re.search(r"/var/www/.*\.(php|jsp|aspx|ashx|sh|py)$|wwwroot.*\.(aspx|ashx|php|jsp)$", tl):
                actor = e.hostname or "endpoint"
                findings.append(
                    Finding(
                        rule="WEB_SHELL_DROP",
                        ts=e.ts,
                        severity=SEVERITY["WEB_SHELL_DROP"],
                        actor=actor,
                        summary=f"File written under web root on {actor}: {e.target} (by {e.image or '?'})",
                        techniques=techniques_for("WEB_SHELL_DROP"),
                        evidence=[_ev_dict(e)],
                        layer="signature",
                        key=f"drop|file|{actor}|{e.target}",
                        related=_host_related(e, [e.target]),
                    )
                )
    return findings

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
node64-to-abuseipdb
===================

Automatischer AbuseIPDB-Reporter für Node64 / Honeypot64 von ipv64.net.

Das Skript holt die Honeypot-Events von der lokalen Node64-API, ordnet jedem
Angriff passende AbuseIPDB-Kategorien zu und meldet die Angreifer-IPs an
AbuseIPDB. Eine lokale Deduplizierung (Cooldown) und ein Limit pro Lauf
schützen davor, das API-Tageslimit von AbuseIPDB zu überschreiten.

Es werden ausschließlich Module der Python-3-Standardbibliothek verwendet.

Projekt:  https://github.com/oDerPaul/node64-to-abuseipdb
Lizenz:   MIT
"""

import argparse
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# Grundeinstellungen
# ---------------------------------------------------------------------------

DEFAULT_CONFIG_FILE = "/etc/node64-abuseipdb/config.env"
CONFIG_ENV_VAR = "NODE64_ABUSEIPDB_CONFIG"  # alternativer Pfad zur Config
ABUSEIPDB_REPORT_URL = "https://api.abuseipdb.com/api/v2/report"
USER_AGENT = "node64-to-abuseipdb/" + __version__
MAX_COMMENT_LENGTH = 1024  # Limit der AbuseIPDB-API
PAUSE_BETWEEN_CALLS = 0.5  # Sekunden zwischen zwei AbuseIPDB-Aufrufen

# Standardwerte – werden von der Config-Datei und danach von
# Umgebungsvariablen überschrieben.
DEFAULTS = {
    "NODE_NAME": "node1",
    "NODE64_KEY": "",
    "ABUSEIPDB_KEY": "",
    "NODE64_HOST": "127.0.0.1",
    "NODE64_PORT": "8080",
    "NODE64_URL": "",  # leer = aus NODE64_HOST und NODE64_PORT zusammensetzen
    "REPORT_SCANS": "true",
    "EXCLUDE_KEYWORDS": "",
    "COOLDOWN_SECONDS": "21600",
    "MAX_PER_RUN": "3",
    "STATE_FILE": "/var/tmp/abuseipdb_seen.json",
    "REQUEST_TIMEOUT": "15",
    "DRY_RUN": "false",
}

# ---------------------------------------------------------------------------
# AbuseIPDB-Kategorien
# Vollständige Liste: https://www.abuseipdb.com/categories
# ---------------------------------------------------------------------------

CAT_FTP_BRUTE_FORCE = 5
CAT_FRAUD_VOIP = 8
CAT_PORT_SCAN = 14
CAT_HACKING = 15
CAT_BRUTE_FORCE = 18
CAT_WEB_APP_ATTACK = 21
CAT_SSH = 22
CAT_IOT_TARGETED = 23

# Feste Zuordnung "<service>:<art>" -> Kategorien.
# Service und Art werden vorher normalisiert (siehe normalize_service /
# normalize_kind), d. h. z. B. "MySQL" -> "db" oder "brute_force" -> "bruteforce".
CATEGORY_MAP = {
    "ssh:bruteforce": [CAT_BRUTE_FORCE, CAT_SSH],
    "telnet:bruteforce": [CAT_BRUTE_FORCE, CAT_IOT_TARGETED],
    "ftp:bruteforce": [CAT_FTP_BRUTE_FORCE, CAT_BRUTE_FORCE],
    "rdp:bruteforce": [CAT_BRUTE_FORCE],
    "vnc:bruteforce": [CAT_BRUTE_FORCE],
    "sip:bruteforce": [CAT_FRAUD_VOIP, CAT_BRUTE_FORCE],
    "smb:bruteforce": [CAT_BRUTE_FORCE],
    "db:bruteforce": [CAT_BRUTE_FORCE],
    "http:bruteforce": [CAT_BRUTE_FORCE, CAT_WEB_APP_ATTACK],
    "http:exploit": [CAT_HACKING, CAT_WEB_APP_ATTACK],
    "http:scan": [CAT_PORT_SCAN, CAT_WEB_APP_ATTACK],
    "iot:exploit": [CAT_HACKING, CAT_IOT_TARGETED],
    "smb:exploit": [CAT_HACKING],
    "generic:probe": [CAT_PORT_SCAN],
}

# Verschiedene Schreibweisen von Diensten auf einen gemeinsamen Namen abbilden.
SERVICE_ALIASES = {
    "https": "http",
    "http-alt": "http",
    "web": "http",
    "sftp": "ssh",
    "ftps": "ftp",
    "ms-wbt-server": "rdp",
    "microsoft-ds": "smb",
    "netbios": "smb",
    "netbios-ssn": "smb",
    "cifs": "smb",
    "mysql": "db",
    "mariadb": "db",
    "postgres": "db",
    "postgresql": "db",
    "mssql": "db",
    "ms-sql": "db",
    "redis": "db",
    "mongodb": "db",
    "mongo": "db",
    "elasticsearch": "db",
    "memcached": "db",
    "database": "db",
    "voip": "sip",
    "mqtt": "iot",
    "adb": "iot",
    "upnp": "iot",
    "tr069": "iot",
    "tr-069": "iot",
    "": "generic",
    "unknown": "generic",
    "tcp": "generic",
    "udp": "generic",
}

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

_LOG_NODE = "-"


def log(level, message):
    """Einheitliche Log-Zeile: Zeitstempel, Node-Name, Level, Nachricht."""
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print("{} [{}] {:<5} {}".format(ts, _LOG_NODE, level, message), flush=True)


# ---------------------------------------------------------------------------
# Konfiguration
# ---------------------------------------------------------------------------


def parse_env_file(path):
    """Liest eine einfache KEY=VALUE-Datei (wie .env). Kommentare mit # erlaubt."""
    values = {}
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export "):].lstrip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            else:
                # Inline-Kommentar ("WERT  # Kommentar") entfernen
                pos = value.find(" #")
                if pos != -1:
                    value = value[:pos].rstrip()
            values[key] = value
    return values


def to_bool(value):
    return str(value).strip().lower() in ("1", "true", "yes", "ja", "on", "y", "j")


def to_int(name, value, minimum):
    try:
        number = int(str(value).strip())
    except ValueError:
        raise ValueError("{} muss eine Zahl sein (aktuell: {!r})".format(name, value))
    if number < minimum:
        raise ValueError("{} muss mindestens {} sein (aktuell: {})".format(name, minimum, number))
    return number


def is_placeholder(value):
    v = str(value).strip()
    return not v or v.upper().startswith("DEIN_") or v.upper().startswith("YOUR_")


def load_config(config_path, force_dry_run=False):
    """Defaults < Config-Datei < Umgebungsvariablen."""
    raw = dict(DEFAULTS)
    file_loaded = False

    if os.path.isfile(config_path):
        try:
            raw.update(parse_env_file(config_path))
            file_loaded = True
        except OSError as exc:
            raise ValueError("Config-Datei {} nicht lesbar: {}".format(config_path, exc))

    for key in DEFAULTS:
        if key in os.environ:
            raw[key] = os.environ[key]

    cfg = {
        "config_path": config_path,
        "config_loaded": file_loaded,
        "node_name": raw["NODE_NAME"].strip() or "node1",
        "node64_key": raw["NODE64_KEY"].strip(),
        "abuseipdb_key": raw["ABUSEIPDB_KEY"].strip(),
        "report_scans": to_bool(raw["REPORT_SCANS"]),
        "exclude_keywords": [k.strip().lower() for k in raw["EXCLUDE_KEYWORDS"].split(",") if k.strip()],
        "cooldown": to_int("COOLDOWN_SECONDS", raw["COOLDOWN_SECONDS"], 0),
        "max_per_run": to_int("MAX_PER_RUN", raw["MAX_PER_RUN"], 1),
        "state_file": raw["STATE_FILE"].strip() or DEFAULTS["STATE_FILE"],
        "timeout": to_int("REQUEST_TIMEOUT", raw["REQUEST_TIMEOUT"], 1),
        "dry_run": force_dry_run or to_bool(raw["DRY_RUN"]),
    }

    url = raw["NODE64_URL"].strip()
    if not url:
        port = to_int("NODE64_PORT", raw["NODE64_PORT"], 1)
        host = raw["NODE64_HOST"].strip() or "127.0.0.1"
        url = "http://{}:{}/api/honeypot/events".format(host, port)
    cfg["node64_url"] = url

    missing = []
    if is_placeholder(cfg["node64_key"]):
        missing.append("NODE64_KEY")
    if is_placeholder(cfg["abuseipdb_key"]) and not cfg["dry_run"]:
        missing.append("ABUSEIPDB_KEY")
    if missing:
        hint = "" if file_loaded else " (Config-Datei {} nicht gefunden)".format(config_path)
        raise ValueError("Fehlende Einstellung(en): {}{}".format(", ".join(missing), hint))

    return cfg


# ---------------------------------------------------------------------------
# HTTP-Hilfen
# ---------------------------------------------------------------------------

SSL_CONTEXT = ssl.create_default_context()
# Node64 läuft lokal und nutzt bei HTTPS oft ein selbstsigniertes Zertifikat.
# Für AbuseIPDB wird das Zertifikat dagegen immer geprüft.
SSL_CONTEXT_LOCAL = ssl._create_unverified_context()


def http_request(url, timeout, headers=None, data=None, method="GET", verify_ssl=True):
    """Führt einen HTTP-Request aus. Gibt (status, body_text, headers) zurück.

    status ist None, wenn keine Verbindung zustande kam.
    """
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    kwargs = {"timeout": timeout}
    if url.lower().startswith("https://"):
        kwargs["context"] = SSL_CONTEXT if verify_ssl else SSL_CONTEXT_LOCAL
    try:
        with urllib.request.urlopen(req, **kwargs) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, body, resp.headers
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001 - Body ist nur Zusatzinfo
            body = ""
        return exc.code, body, exc.headers
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return None, str(reason), None


def api_error_detail(body):
    """Liest die Fehlermeldung aus einer AbuseIPDB-JSON-Antwort."""
    try:
        data = json.loads(body)
        errors = data.get("errors") or []
        if errors and isinstance(errors[0], dict):
            return str(errors[0].get("detail", "")).strip()
    except (ValueError, AttributeError):
        pass
    return body.strip()[:200]


# ---------------------------------------------------------------------------
# Node64 / Honeypot64
# ---------------------------------------------------------------------------


def fetch_events(cfg):
    headers = {
        "Authorization": "Bearer " + cfg["node64_key"],
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    status, body, _ = http_request(cfg["node64_url"], cfg["timeout"], headers=headers, verify_ssl=False)
    if status is None:
        raise RuntimeError("Node64 nicht erreichbar ({}): {}".format(cfg["node64_url"], body))
    if status in (401, 403):
        raise RuntimeError("Node64 lehnt den API-Key ab (HTTP {}). NODE64_KEY prüfen.".format(status))
    if status != 200:
        raise RuntimeError("Node64 antwortet mit HTTP {}: {}".format(status, body.strip()[:200]))
    try:
        data = json.loads(body)
    except ValueError:
        raise RuntimeError("Node64-Antwort ist kein gültiges JSON: {}".format(body.strip()[:200]))
    return extract_event_list(data)


def extract_event_list(data):
    """Akzeptiert sowohl eine reine Liste als auch {"events": [...]} o. Ä."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("events", "data", "items", "results"):
            value = data.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                nested = extract_event_list(value)
                if nested:
                    return nested
    return []


def first_value(ev, *keys):
    for key in keys:
        value = ev.get(key)
        if value not in (None, ""):
            return value
    return None


def normalize_ip(value):
    """Gibt die IP als String zurück oder None, falls ungültig.

    Akzeptiert auch "1.2.3.4:5678" und "[2001:db8::1]:5678".
    """
    if value is None:
        return None
    text = str(value).strip()
    candidates = [text]
    if text.startswith("[") and "]" in text:
        candidates.append(text[1:text.index("]")])
    elif text.count(":") == 1:
        candidates.append(text.split(":", 1)[0])
    for candidate in candidates:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return None


def is_reportable_ip(ip):
    """Nur öffentliche IPs melden (keine privaten, Loopback- oder Reserved-Adressen)."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Kategorisierung
# ---------------------------------------------------------------------------


def normalize_service(service):
    s = str(service or "").strip().lower()
    return SERVICE_ALIASES.get(s, s)


def normalize_kind(kind):
    """Bildet beliebige Angriffs-Bezeichnungen auf bruteforce/exploit/scan/probe ab."""
    k = str(kind or "").strip().lower()
    compact = k.replace("-", "").replace("_", "").replace(" ", "")
    if any(word in compact for word in ("brute", "login", "auth", "credential", "password")):
        return "bruteforce"
    if any(word in compact for word in ("exploit", "inject", "shell", "payload", "malware", "attack")):
        return "exploit"
    if "scan" in compact:
        return "scan"
    if any(word in compact for word in ("probe", "connect", "banner", "handshake")):
        return "probe"
    return compact or "unknown"


def is_scan(kind):
    """True für Port-Scans und Probes."""
    return normalize_kind(kind) in ("scan", "probe")


def get_categories(kind, service):
    """Liefert eine sortierte Liste von AbuseIPDB-Kategorien.

    Honeypot64 liefert im Feld "kind" meist schon "<dienst>:<art>",
    z. B. "ssh:bruteforce" oder "http:scan".

    1. kind steht direkt in CATEGORY_MAP          -> diese Kategorien
    2. "<service>:<art>" (normalisiert) in der Map -> diese Kategorien
    3. Fallback anhand der Angriffsart, ergänzt um dienstspezifische
       Kategorien – so werden auch neue/unbekannte Angriffe sinnvoll gemeldet.
    """
    raw_kind = str(kind or "").strip().lower()
    mapped = CATEGORY_MAP.get(raw_kind)
    if mapped:
        return sorted(set(mapped))

    # "dienst:art" im kind-Feld zerlegen, falls service fehlt/abweicht
    kind_service, _, kind_type = raw_kind.rpartition(":")
    k = normalize_kind(kind_type or raw_kind)
    s = normalize_service(service)
    if s == "generic" and kind_service:
        s = normalize_service(kind_service)

    for candidate in ("{}:{}".format(s, k), "{}:{}".format(normalize_service(kind_service), k)):
        mapped = CATEGORY_MAP.get(candidate)
        if mapped:
            return sorted(set(mapped))

    if k == "bruteforce":
        cats = {CAT_BRUTE_FORCE}
    elif k == "exploit":
        cats = {CAT_HACKING}
    elif k in ("scan", "probe"):
        cats = {CAT_PORT_SCAN}
    else:  # unbekannte Angriffsart: allgemeiner Fallback
        cats = {CAT_PORT_SCAN, CAT_HACKING}

    if "iot" in raw_kind:
        cats.add(CAT_IOT_TARGETED)

    if s == "ssh":
        cats.add(CAT_SSH)
    elif s in ("telnet", "iot"):
        cats.add(CAT_IOT_TARGETED)
    elif s == "http":
        cats.add(CAT_WEB_APP_ATTACK)
    elif s == "ftp" and k == "bruteforce":
        cats.add(CAT_FTP_BRUTE_FORCE)
    elif s == "sip" and k != "scan":
        cats.add(CAT_FRAUD_VOIP)

    return sorted(cats)


def is_excluded(ev, keywords):
    if not keywords:
        return False
    haystack = json.dumps(ev, ensure_ascii=False, default=str).lower()
    return any(word in haystack for word in keywords)


# ---------------------------------------------------------------------------
# State (Deduplizierung)
# ---------------------------------------------------------------------------


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        log("WARN", "State-Datei {} unlesbar ({}) - starte mit leerem State".format(path, exc))
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(ip): float(ts) for ip, ts in data.items() if isinstance(ts, (int, float))}


def save_state(path, state):
    tmp = path + ".tmp"
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=0, sort_keys=True)
        os.replace(tmp, path)
    except OSError as exc:
        log("WARN", "State-Datei {} konnte nicht gespeichert werden: {}".format(path, exc))


def prune_state(state, cooldown, now):
    return {ip: ts for ip, ts in state.items() if now - ts < cooldown}


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------


def report_ip(cfg, ip, categories, comment):
    payload = urllib.parse.urlencode({
        "ip": ip,
        "categories": ",".join(str(c) for c in categories),
        "comment": comment,
    }).encode("utf-8")
    headers = {
        "Key": cfg["abuseipdb_key"],
        "Accept": "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": USER_AGENT,
    }
    return http_request(ABUSEIPDB_REPORT_URL, cfg["timeout"], headers=headers, data=payload, method="POST")


def build_comment(node_name, service, port, kind):
    comment = "Honeypot64-{} ({}/{}): {}".format(node_name, service, port, kind)
    return comment[:MAX_COMMENT_LENGTH]


# ---------------------------------------------------------------------------
# Hauptprogramm
# ---------------------------------------------------------------------------


def run(cfg):
    now = time.time()
    state = prune_state(load_state(cfg["state_file"]), cfg["cooldown"], now)

    try:
        events = fetch_events(cfg)
    except RuntimeError as exc:
        log("ERROR", str(exc))
        return 2

    stats = {"events": len(events), "reported": 0, "cooldown": 0, "filtered": 0,
             "invalid": 0, "rejected": 0, "errors": 0}
    handled_ips = set()
    attempts = 0  # API-Aufrufe (für die Pause)
    sent = 0      # erfolgreiche Meldungen (zählt für MAX_PER_RUN)
    stop_reason = ""

    if cfg["dry_run"]:
        log("INFO", "DRY-RUN aktiv - es wird nichts an AbuseIPDB gesendet")

    try:
        for ev in events:
            if sent >= cfg["max_per_run"]:
                stop_reason = "MAX_PER_RUN ({}) erreicht".format(cfg["max_per_run"])
                break
            if not isinstance(ev, dict):
                stats["invalid"] += 1
                continue

            ip = normalize_ip(first_value(ev, "src", "ip", "src_ip", "source_ip"))
            if not ip or not is_reportable_ip(ip):
                stats["invalid"] += 1
                continue
            if ip in handled_ips:
                continue

            kind = str(first_value(ev, "kind", "type", "category", "event_type", "attack", "event") or "unknown")
            service = str(first_value(ev, "service", "proto", "protocol", "module") or "unknown")
            port = str(first_value(ev, "port", "dst_port", "dest_port", "dport", "local_port") or "?")

            if is_excluded(ev, cfg["exclude_keywords"]):
                stats["filtered"] += 1
                continue
            if not cfg["report_scans"] and is_scan(kind):
                stats["filtered"] += 1
                continue

            last = state.get(ip)
            if last is not None and now - last < cfg["cooldown"]:
                stats["cooldown"] += 1
                handled_ips.add(ip)
                continue

            categories = get_categories(kind, service)
            cat_text = ",".join(str(c) for c in categories)
            comment = build_comment(cfg["node_name"], service, port, kind)
            info = "{} typ={} dienst={}/{} kat={}".format(ip, kind, service, port, cat_text)

            handled_ips.add(ip)
            attempts += 1

            if cfg["dry_run"]:
                log("DRY", "{} -> \"{}\"".format(info, comment))
                sent += 1
                continue

            if attempts > 1:
                time.sleep(PAUSE_BETWEEN_CALLS)

            status, body, headers = report_ip(cfg, ip, categories, comment)

            if status == 200:
                state[ip] = time.time()
                stats["reported"] += 1
                sent += 1
                remaining = headers.get("X-RateLimit-Remaining") if headers else None
                extra = " (Rest heute: {})".format(remaining) if remaining is not None else ""
                log("OK", "{} HTTP 200{}".format(info, extra))
            elif status == 429:
                # Bereits innerhalb 15 Min. gemeldet (z. B. von einer anderen
                # eigenen Node) oder Tageslimit erreicht -> lokal als gesehen markieren.
                state[ip] = time.time()
                stats["rejected"] += 1
                detail = api_error_detail(body)
                log("SKIP", "{} HTTP 429 {}".format(info, detail))
                if "daily" in detail.lower() or "per day" in detail.lower():
                    stop_reason = "AbuseIPDB-Tageslimit erreicht (Reset 00:00 UTC)"
                    break
            elif status == 422:
                # Ungültige Anfrage (z. B. IP von AbuseIPDB nicht akzeptiert) ->
                # nicht endlos erneut versuchen.
                state[ip] = time.time()
                stats["rejected"] += 1
                log("SKIP", "{} HTTP 422 {}".format(info, api_error_detail(body)))
            elif status in (401, 403):
                stats["errors"] += 1
                log("ERROR", "{} HTTP {} - ABUSEIPDB_KEY ungültig? {}".format(info, status, api_error_detail(body)))
                stop_reason = "AbuseIPDB lehnt den API-Key ab"
                break
            else:
                # Netzwerkfehler / 5xx: nicht markieren, Lauf beenden und beim nächsten
                # Lauf erneut versuchen (vermeidet viele Timeouts hintereinander).
                stats["errors"] += 1
                code = "HTTP {}".format(status) if status is not None else "keine Verbindung"
                log("ERROR", "{} {} {}".format(info, code, api_error_detail(body or "")))
                stop_reason = "AbuseIPDB nicht erreichbar - nächster Versuch beim nächsten Lauf"
                break
    finally:
        if not cfg["dry_run"]:
            save_state(cfg["state_file"], state)

    summary = ("Fertig: {events} Events, {reported} gemeldet, {cooldown} im Cooldown, "
               "{filtered} gefiltert, {invalid} ungültig/privat, {rejected} abgelehnt, "
               "{errors} Fehler").format(**stats)
    if stop_reason:
        summary += " - " + stop_reason
    log("INFO", summary)
    return 1 if stats["errors"] else 0


def main(argv=None):
    global _LOG_NODE

    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(
        description="Meldet Angreifer aus Node64 / Honeypot64 (ipv64.net) automatisch an AbuseIPDB.")
    parser.add_argument("-c", "--config",
                        default=os.environ.get(CONFIG_ENV_VAR, DEFAULT_CONFIG_FILE),
                        help="Pfad zur Config-Datei (Standard: %(default)s)")
    parser.add_argument("-n", "--dry-run", action="store_true",
                        help="Nur anzeigen, was gemeldet würde - nichts senden")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config, force_dry_run=args.dry_run)
    except ValueError as exc:
        log("ERROR", "Konfiguration: {}".format(exc))
        return 1

    _LOG_NODE = cfg["node_name"]
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main())

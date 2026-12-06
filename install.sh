#!/usr/bin/env bash
# =============================================================================
#  node64-to-abuseipdb – interaktives Installationsskript
#  Automatischer AbuseIPDB-Reporter für Node64 / Honeypot64 von ipv64.net
#
#  Aufruf (im Projektordner):   sudo bash install.sh
# =============================================================================
set -euo pipefail

SCRIPT_NAME="node64-abuseipdb.py"
BIN_DIR="/usr/local/bin"
CONF_DIR="/etc/node64-abuseipdb"
CONF_FILE="${CONF_DIR}/config.env"
LOG_FILE="/var/log/node64-abuseipdb.log"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()    { printf '\033[1;32m OK\033[0m %s\n' "$*"; }
warn()  { printf '\033[1;33m !!\033[0m %s\n' "$*"; }
fail()  { printf '\033[1;31mERR\033[0m %s\n' "$*" >&2; exit 1; }

# Frage mit Standardwert:  ask VAR "Frage" "Standard"
ask() {
    local __var="$1" __prompt="$2" __default="${3:-}" __answer
    if [[ -n "$__default" ]]; then
        read -r -p "$__prompt [$__default]: " __answer || true
        __answer="${__answer:-$__default}"
    else
        read -r -p "$__prompt: " __answer || true
    fi
    printf -v "$__var" '%s' "$__answer"
}

# Verdeckte Eingabe (API-Keys), Pflichtfeld:  ask_secret VAR "Frage"
ask_secret() {
    local __var="$1" __prompt="$2" __answer=""
    while [[ -z "$__answer" ]]; do
        read -r -s -p "$__prompt: " __answer || true
        echo
        [[ -z "$__answer" ]] && warn "Darf nicht leer sein."
    done
    printf -v "$__var" '%s' "$__answer"
}

# Ja/Nein-Frage:  ask_yes_no "Frage" "j|n"  -> Rückgabewert 0 = ja
ask_yes_no() {
    local __prompt="$1" __default="${2:-n}" __answer
    read -r -p "$__prompt [$( [[ $__default == j ]] && echo 'J/n' || echo 'j/N' )]: " __answer || true
    __answer="${__answer:-$__default}"
    [[ "${__answer,,}" =~ ^(j|ja|y|yes)$ ]]
}

# --- Vorprüfungen ------------------------------------------------------------

[[ $EUID -eq 0 ]] || fail "Bitte mit root-Rechten ausführen:  sudo bash install.sh"
[[ -f "$SRC_DIR/$SCRIPT_NAME" ]] || fail "$SCRIPT_NAME nicht gefunden (install.sh im Projektordner starten)."
[[ -f "$SRC_DIR/config.env.example" ]] || fail "config.env.example nicht gefunden."

PYTHON_BIN="$(command -v python3 || true)"
[[ -n "$PYTHON_BIN" ]] || fail "python3 nicht gefunden. Installieren mit:  apt install python3"
ok "Python gefunden: $("$PYTHON_BIN" --version 2>&1)"

echo
echo "=================================================================="
echo "  node64-to-abuseipdb – Installation"
echo "  AbuseIPDB-Reporter für Node64 / Honeypot64 (ipv64.net)"
echo "=================================================================="
echo

# --- Skript installieren -----------------------------------------------------

info "Installiere Skript nach $BIN_DIR/$SCRIPT_NAME"
install -m 0755 "$SRC_DIR/$SCRIPT_NAME" "$BIN_DIR/$SCRIPT_NAME"
ok "Skript installiert"

# --- Konfiguration -----------------------------------------------------------

WRITE_CONFIG=1
if [[ -f "$CONF_FILE" ]]; then
    warn "Es existiert bereits eine Konfiguration: $CONF_FILE"
    if ask_yes_no "Neu erstellen? (die alte wird als .bak gesichert)" "n"; then
        cp -p "$CONF_FILE" "$CONF_FILE.bak"
        ok "Sicherung: $CONF_FILE.bak"
    else
        WRITE_CONFIG=0
        ok "Bestehende Konfiguration bleibt unverändert"
    fi
fi

if [[ $WRITE_CONFIG -eq 1 ]]; then
    echo
    info "Bitte die folgenden Angaben machen (Enter = Vorschlag übernehmen):"
    ask NODE_NAME   "Name dieser Node (erscheint im AbuseIPDB-Kommentar)" "$(hostname -s 2>/dev/null || echo node1)"
    ask NODE64_PORT "Port der Node64-API" "8080"
    [[ "$NODE64_PORT" =~ ^[0-9]+$ ]] || fail "Ungültiger Port: $NODE64_PORT"
    echo "Den Node64-API-Key findest du in der Node64-Weboberfläche unter: System -> API"
    ask_secret NODE64_KEY "Node64-API-Key (Eingabe unsichtbar)"
    echo "Den AbuseIPDB-API-Key erstellst du unter: https://www.abuseipdb.com/account/api"
    ask_secret ABUSEIPDB_KEY "AbuseIPDB-API-Key (Eingabe unsichtbar)"
    if ask_yes_no "Auch Port-Scans/Probes melden? (nein = nur Bruteforce & Exploits)" "j"; then
        REPORT_SCANS=true
    else
        REPORT_SCANS=false
    fi

    mkdir -p "$CONF_DIR"
    chmod 0700 "$CONF_DIR"
    umask 077
    # Werte über ENVIRON übergeben -> Sonderzeichen in Keys sind unproblematisch
    NODE_NAME="$NODE_NAME" NODE64_PORT="$NODE64_PORT" NODE64_KEY="$NODE64_KEY" \
    ABUSEIPDB_KEY="$ABUSEIPDB_KEY" REPORT_SCANS="$REPORT_SCANS" \
    awk '
        BEGIN { split("NODE_NAME NODE64_PORT NODE64_KEY ABUSEIPDB_KEY REPORT_SCANS", keys, " ") }
        {
            for (i in keys) {
                if (index($0, keys[i] "=") == 1) { print keys[i] "=" ENVIRON[keys[i]]; next }
            }
            print
        }
    ' "$SRC_DIR/config.env.example" > "$CONF_FILE"
    chmod 0600 "$CONF_FILE"
    ok "Konfiguration geschrieben: $CONF_FILE (nur für root lesbar)"
fi

# --- Log-Datei ---------------------------------------------------------------

touch "$LOG_FILE"
chmod 0640 "$LOG_FILE"
ok "Log-Datei: $LOG_FILE"

# --- Testlauf ----------------------------------------------------------------

echo
if ask_yes_no "Jetzt einen Testlauf (Dry-Run, es wird nichts gemeldet) starten?" "j"; then
    echo "------------------------------------------------------------------"
    "$PYTHON_BIN" "$BIN_DIR/$SCRIPT_NAME" --dry-run || warn "Testlauf meldet Fehler – bitte Ausgabe oben prüfen."
    echo "------------------------------------------------------------------"
fi

# --- Cronjob ausgeben --------------------------------------------------------

CMD="$PYTHON_BIN $BIN_DIR/$SCRIPT_NAME >> $LOG_FILE 2>&1"

echo
info "Fertig! Jetzt nur noch den Cronjob eintragen:"
echo
echo "   sudo crontab -e"
echo
if ask_yes_no "Betreibst du MEHRERE Nodes mit demselben AbuseIPDB-Account?" "n"; then
    echo
    echo "Diese Zeile einfügen (Multi-Node, mit zufälliger Verzögerung 0-240 s):"
    echo
    echo "*/5 * * * * sleep \$(shuf -i 0-240 -n 1); $CMD"
else
    echo
    echo "Diese Zeile einfügen (einzelner Server, alle 5 Minuten):"
    echo
    echo "*/5 * * * * $CMD"
fi
echo
echo "Log live ansehen:   tail -f $LOG_FILE"
echo "Config bearbeiten:  sudo nano $CONF_FILE"
echo

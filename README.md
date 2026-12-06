<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ipv64.net/img/node64/node64_dark.svg">
    <img src="https://ipv64.net/img/node64/node64.svg" alt="Node64" height="60">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ipv64.net/img/node64/honeypot64_dark.svg">
    <img src="https://ipv64.net/img/node64/honeypot64.svg" alt="Honeypot64" height="60">
  </picture>
</p>

# node64-to-abuseipdb

**Automatischer AbuseIPDB-Reporter für Node64 / Honeypot64 von [ipv64.net](https://ipv64.net)**

Du betreibst einen **Node64** mit aktivem **Honeypot64**-Modul von **ipv64.net**? Dann meldet dieses kleine Python-Skript die Angreifer, die in deinem Honeypot landen, automatisch an [AbuseIPDB](https://www.abuseipdb.com). Mit passenden Kategorien, ohne doppelte Meldungen und ohne dass du dein API-Tageslimit sprengst.

```
2026-12-06 17:05:01 [fra1] OK    203.0.113.45 typ=ssh:bruteforce dienst=ssh/22 kat=18,22 HTTP 200 (Rest heute: 873)
```

---

## Inhalt

- [Features](#features)
- [Voraussetzungen](#voraussetzungen)
- [Schritt 1: API-Keys besorgen](#schritt-1-api-keys-besorgen)
- [Schritt 2: Installation](#schritt-2-installation)
- [Schritt 3: Erster Testlauf](#schritt-3-erster-testlauf)
- [Schritt 4: Cronjob einrichten](#schritt-4-cronjob-einrichten)
- [AbuseIPDB-Tageslimits & empfohlene Werte](#abuseipdb-tageslimits--empfohlene-werte)
- [Alle Einstellungen](#alle-einstellungen)
- [Kategorien](#kategorien)
- [Troubleshooting / FAQ](#troubleshooting--faq)
- [Update](#update)
- [Lizenz](#lizenz)

---

## Features

- ✅ **Keine Abhängigkeiten:** nur Python 3 Standardbibliothek, kein `pip install` nötig
- ✅ **Single- und Multi-Node-fähig:** ein Server oder viele Nodes mit demselben AbuseIPDB-Account
- ✅ **Automatische Kategorisierung:** SSH-, Telnet-, FTP-, RDP-, VNC-, SIP-, SMB-, Datenbank- und HTTP-Angriffe bekommen passende AbuseIPDB-Kategorien. Auch neue/unbekannte Angriffsarten werden sinnvoll zugeordnet.
- ✅ **Schutz vor API-Limit-Überschreitung:** lokaler Cooldown pro IP, Maximalzahl Meldungen pro Lauf, sauberer Umgang mit `HTTP 429`
- ✅ **Update-sicher:** API-Keys liegen in einer eigenen Config-Datei (`/etc/node64-abuseipdb/config.env`), nicht im Skript
- ✅ **Wahlweise nur „echte“ Angriffe:** mit `REPORT_SCANS=false` werden nur Bruteforce-Versuche und Exploits gemeldet, keine Port-Scans
- ✅ **Testmodus:** `--dry-run` zeigt, was gemeldet würde, ohne etwas zu senden
- ✅ **Verständliche Logs** mit Zeitstempel, Node-Name, IP, Angriffstyp, Kategorien und HTTP-Status

---

## Voraussetzungen

| Was | Details |
|---|---|
| Betriebssystem | Debian oder Ubuntu (andere Linux-Systeme funktionieren meist auch) |
| Python | Python 3.6 oder neuer (`python3 --version`), auf Debian/Ubuntu meist schon vorhanden |
| Node64 | ein laufender Node64 von ipv64.net mit **aktivem Honeypot64-Modul** |
| AbuseIPDB | ein (kostenloser) Account auf [abuseipdb.com](https://www.abuseipdb.com/register) |

Python fehlt? Dann einmal installieren:

```bash
sudo apt update && sudo apt install -y python3
```

---

## Schritt 1: API-Keys besorgen

Du brauchst **zwei** API-Keys.

### 1a) Node64-API-Key

1. Öffne die Node64-Weboberfläche im Browser, z. B. `http://<deine-server-ip>:8080`
2. Gehe zu **System → API**
3. Kopiere den dort angezeigten API-Key (oder erstelle einen neuen)

### 1b) AbuseIPDB-API-Key

1. Melde dich auf [abuseipdb.com](https://www.abuseipdb.com) an
2. Öffne **Account → API** (direkt: <https://www.abuseipdb.com/account/api>)
3. Klicke auf **Create Key**, vergib einen Namen (z. B. `node64`) und kopiere den Key

> 🔒 Beide Keys sind wie Passwörter. Nicht weitergeben und niemals in ein Git-Repository hochladen. Die mitgelieferte `.gitignore` schließt `config.env` deshalb automatisch aus.

---

## Schritt 2: Installation

Zuerst das Projekt auf den Server holen:

```bash
sudo apt install -y git
git clone https://github.com/oDerPaul/node64-to-abuseipdb.git
cd node64-to-abuseipdb
```

> Kein `git`? Du kannst auch auf GitHub unter **Code → Download ZIP** herunterladen und entpacken.

### Variante A: Einfach, mit `install.sh` (empfohlen)

```bash
sudo bash install.sh
```

Das Skript

- kopiert `node64-abuseipdb.py` nach `/usr/local/bin/` und macht es ausführbar,
- fragt **Node-Name**, **Port** (Standard `8080`) und die beiden **API-Keys** ab,
- legt die Konfiguration unter `/etc/node64-abuseipdb/config.env` an (nur für root lesbar),
- legt die Log-Datei `/var/log/node64-abuseipdb.log` an,
- startet auf Wunsch einen Testlauf und
- gibt dir den fertigen Cronjob zum Kopieren aus.

Danach weiter mit [Schritt 3](#schritt-3-erster-testlauf).

### Variante B: Manuell

```bash
# 1. Skript installieren
sudo install -m 0755 node64-abuseipdb.py /usr/local/bin/node64-abuseipdb.py

# 2. Konfiguration anlegen
sudo mkdir -p /etc/node64-abuseipdb
sudo cp config.env.example /etc/node64-abuseipdb/config.env
sudo chmod 600 /etc/node64-abuseipdb/config.env

# 3. Konfiguration bearbeiten
sudo nano /etc/node64-abuseipdb/config.env
```

Trage mindestens diese Werte ein:

```ini
NODE_NAME=fra1
NODE64_KEY=dein-node64-key
ABUSEIPDB_KEY=dein-abuseipdb-key
```

(In `nano`: speichern mit `Strg+O`, `Enter`, beenden mit `Strg+X`.)

### Hinweis zum Port (Standard `8080`)

Das Skript fragt die Events standardmäßig hier ab:

```
http://127.0.0.1:8080/api/honeypot/events
```

Läuft dein Node64 auf einem **anderen Port**, ändere in der `config.env` einfach:

```ini
NODE64_PORT=9090
```

Läuft die Node64-API auf einem anderen Rechner oder unter einem ganz anderen Pfad, kannst du auch die komplette URL setzen:

```ini
NODE64_URL=http://192.168.1.50:8080/api/honeypot/events
```

Welchen Port dein Node64 nutzt, siehst du z. B. mit:

```bash
sudo ss -tlnp | grep -i node
```

---

## Schritt 3: Erster Testlauf

**Zuerst im Testmodus** (es wird nichts an AbuseIPDB gesendet):

```bash
sudo python3 /usr/local/bin/node64-abuseipdb.py --dry-run
```

Beispielausgabe:

```
2026-12-06 17:00:12 [fra1] INFO  DRY-RUN aktiv - es wird nichts an AbuseIPDB gesendet
2026-12-06 17:00:12 [fra1] DRY   203.0.113.45 typ=ssh:bruteforce dienst=ssh/22 kat=18,22 -> "Honeypot64-fra1 (ssh/22): ssh:bruteforce"
2026-12-06 17:00:12 [fra1] DRY   198.51.100.7 typ=http:scan dienst=http/80 kat=14,21 -> "Honeypot64-fra1 (http/80): http:scan"
2026-12-06 17:00:12 [fra1] DRY   192.0.2.99 typ=telnet:bruteforce dienst=telnet/23 kat=18,23 -> "Honeypot64-fra1 (telnet/23): telnet:bruteforce"
2026-12-06 17:00:12 [fra1] INFO  Fertig: 57 Events, 0 gemeldet, 0 im Cooldown, 0 gefiltert, 2 ungültig/privat, 0 abgelehnt, 0 Fehler - MAX_PER_RUN (3) erreicht
```

Sieht gut aus? Dann **echter Lauf**:

```bash
sudo python3 /usr/local/bin/node64-abuseipdb.py
```

Beispiel einer erfolgreichen Ausgabe:

```
2026-12-06 17:01:03 [fra1] OK    203.0.113.45 typ=ssh:bruteforce dienst=ssh/22 kat=18,22 HTTP 200 (Rest heute: 997)
2026-12-06 17:01:04 [fra1] OK    198.51.100.7 typ=http:scan dienst=http/80 kat=14,21 HTTP 200 (Rest heute: 996)
2026-12-06 17:01:04 [fra1] SKIP  192.0.2.99 typ=telnet:bruteforce dienst=telnet/23 kat=18,23 HTTP 429 You can only report the same IP address (`192.0.2.99`) once in 15 minutes.
2026-12-06 17:01:04 [fra1] INFO  Fertig: 57 Events, 2 gemeldet, 0 im Cooldown, 0 gefiltert, 2 ungültig/privat, 1 abgelehnt, 0 Fehler - MAX_PER_RUN (3) erreicht
```

Deine Meldungen siehst du anschließend auf AbuseIPDB unter **Account → Reports**.

> Die Werte in `typ=` und `dienst=` kommen direkt aus deinem Honeypot64. Honeypot64 liefert den Typ im Format `dienst:art` (z. B. `ssh:bruteforce`). Die Kategorisierung kommt aber auch mit anderen Schreibweisen zurecht.

---

## Schritt 4: Cronjob einrichten

Damit das Skript automatisch läuft, trägst du es in die Crontab von **root** ein:

```bash
sudo crontab -e
```

(Beim ersten Mal wirst du nach einem Editor gefragt. `nano` ist am einfachsten.)

### Einzelner Server

Alle 5 Minuten ausführen. Diese Zeile ans Ende der Datei einfügen:

```cron
*/5 * * * * /usr/bin/python3 /usr/local/bin/node64-abuseipdb.py >> /var/log/node64-abuseipdb.log 2>&1
```

### Mehrere Server (Multi-Node)

Wenn mehrere Nodes **denselben AbuseIPDB-Account** benutzen, sollten sie nicht alle in derselben Sekunde melden. Sonst meldet Node A eine IP und Node B bekommt für dieselbe IP sofort ein `HTTP 429`, weil AbuseIPDB dieselbe IP vom selben Account nur einmal pro 15 Minuten annimmt. Deshalb wartet jede Node vor dem Start eine zufällige Zeit zwischen 0 und 240 Sekunden:

```cron
*/5 * * * * sleep $(shuf -i 0-240 -n 1); /usr/bin/python3 /usr/local/bin/node64-abuseipdb.py >> /var/log/node64-abuseipdb.log 2>&1
```

Auf jeder Node einen **eigenen `NODE_NAME`** in der `config.env` setzen, damit du in den Meldungen erkennst, welche Node angegriffen wurde.

> **Warum `shuf` und nicht `$RANDOM % 240`?**
> Cron führt Befehle unter Debian/Ubuntu mit `/bin/sh` (= `dash`) aus. `dash` kennt die Variable `$RANDOM` nicht, sie ist dort einfach leer. Außerdem hat das Zeichen `%` in einer Crontab eine Sonderbedeutung (es wird zu einem Zeilenumbruch) und müsste als `\%` geschrieben werden. `shuf -i 0-240 -n 1` umgeht beide Probleme und ist auf jedem Debian/Ubuntu vorhanden.

### Log-Datei klein halten (optional)

Damit die Log-Datei nicht endlos wächst, eine Datei `/etc/logrotate.d/node64-abuseipdb` anlegen:

```
/var/log/node64-abuseipdb.log {
    weekly
    rotate 4
    compress
    missingok
    notifempty
}
```

---

## AbuseIPDB-Tageslimits & empfohlene Werte

AbuseIPDB begrenzt die Anzahl der Meldungen **pro Account und Tag**. Das Limit gilt für alle deine Nodes **zusammen**. Das Tageslimit wird jeden Tag um **00:00 UTC** zurückgesetzt.

**Faustformel:**

```
max. Meldungen pro Tag  =  Anzahl Server  ×  (1440 / Intervall in Minuten)  ×  MAX_PER_RUN
```

Der Wert sollte unter deinem Tageslimit liegen. Die Empfehlungen unten lassen etwas Luft für manuelle Meldungen.

| Plan | Limit / Tag | Szenario | `MAX_PER_RUN` | `COOLDOWN_SECONDS` | Cron-Intervall | max. Meldungen / Tag |
|---|---|---|---|---|---|---|
| **Free** (Individual) | 1.000 | 1 Server | `3` | `21600` (6 h) | alle 5 Min. (`*/5`) | 1 × 288 × 3 = **864** |
| **Free** (Individual) | 1.000 | 3 Server | `2` | `43200` (12 h) | alle 10 Min. (`*/10`) | 3 × 144 × 2 = **864** |
| **Webmaster** | 3.000 | 1 Server | `8` | `21600` (6 h) | alle 5 Min. (`*/5`) | 1 × 288 × 8 = **2.304** |
| **Webmaster** | 3.000 | 3 Server | `3` | `21600` (6 h) | alle 5 Min. (`*/5`) | 3 × 288 × 3 = **2.592** |
| **Supporter** | 5.000 | 1 Server | `15` | `14400` (4 h) | alle 5 Min. (`*/5`) | 1 × 288 × 15 = **4.320** |
| **Supporter** | 5.000 | 3 Server | `5` | `14400` (4 h) | alle 5 Min. (`*/5`) | 3 × 288 × 5 = **4.320** |

Bei **mehr als 3 Servern** einfach die Formel nutzen. Beispiel: 5 Server im Free-Plan → `MAX_PER_RUN=1` und Intervall `*/10` → 5 × 144 × 1 = 720 pro Tag.

> 💡 Der `COOLDOWN_SECONDS` verhindert, dass dieselbe IP immer wieder gemeldet wird. Ein längerer Cooldown spart Meldungen und lässt mehr Platz für **neue** Angreifer.

---

## Alle Einstellungen

Alle Werte stehen in `/etc/node64-abuseipdb/config.env`. Jeder Wert kann zusätzlich per Umgebungsvariable überschrieben werden.

| Einstellung | Standard | Bedeutung |
|---|---|---|
| `NODE_NAME` | `node1` | Name der Node, erscheint im Kommentar |
| `NODE64_KEY` | – | API-Key aus Node64 (**System → API**) |
| `NODE64_PORT` | `8080` | Port der Node64-API |
| `NODE64_HOST` | `127.0.0.1` | Host der Node64-API |
| `NODE64_URL` | *(leer)* | Komplette Events-URL, überschreibt Host/Port |
| `ABUSEIPDB_KEY` | – | API-Key von AbuseIPDB |
| `REPORT_SCANS` | `true` | `true` = alles melden, `false` = nur Bruteforce & Exploits |
| `EXCLUDE_KEYWORDS` | *(leer)* | Kommagetrennte Wörter. Passende Events werden **nicht** gemeldet. |
| `COOLDOWN_SECONDS` | `21600` | Sperrzeit pro IP nach einer Meldung (6 h) |
| `MAX_PER_RUN` | `3` | Max. erfolgreiche Meldungen pro Skript-Lauf (`HTTP 429` zählt nicht mit) |
| `STATE_FILE` | `/var/tmp/abuseipdb_seen.json` | Speichert, welche IP wann gemeldet wurde |
| `REQUEST_TIMEOUT` | `15` | Timeout für HTTP-Anfragen in Sekunden |
| `DRY_RUN` | `false` | `true` = Testmodus, nichts wird gesendet |

**Kommentar-Format** auf AbuseIPDB:

```
Honeypot64-{NODE_NAME} ({service}/{port}): {kind}
```

z. B. `Honeypot64-fra1 (ssh/22): ssh:bruteforce`

**Ausschlussliste:** Standardmäßig wird **nichts** herausgefiltert. Möchtest du z. B. SIP-Rauschen oder eine bestimmte IP ignorieren:

```ini
EXCLUDE_KEYWORDS="sip,203.0.113.10"
```

Private, lokale und reservierte IP-Adressen (z. B. `192.168.x.x`, `10.x.x.x`, `127.0.0.1`) werden grundsätzlich nie gemeldet.

**Andere Config-Datei verwenden:**

```bash
python3 /usr/local/bin/node64-abuseipdb.py --config /pfad/zur/config.env
```

---

## Kategorien

Honeypot64 liefert im Feld `kind` direkt den Angriffstyp im Format `dienst:art`, z. B. `ssh:bruteforce`. Daraus ergeben sich eine oder mehrere [AbuseIPDB-Kategorien](https://www.abuseipdb.com/categories):

| Angriff | Kategorien |
|---|---|
| `ssh:bruteforce` | 18 Brute-Force, 22 SSH |
| `telnet:bruteforce` | 18 Brute-Force, 23 IoT Targeted |
| `ftp:bruteforce` | 5 FTP Brute-Force, 18 Brute-Force |
| `rdp:bruteforce`, `vnc:bruteforce`, `smb:bruteforce`, `db:bruteforce` | 18 Brute-Force |
| `sip:bruteforce` | 8 Fraud VoIP, 18 Brute-Force |
| `http:bruteforce` | 18 Brute-Force, 21 Web App Attack |
| `http:exploit` | 15 Hacking, 21 Web App Attack |
| `http:scan` | 14 Port Scan, 21 Web App Attack |
| `iot:exploit` | 15 Hacking, 23 IoT Targeted |
| `smb:exploit` | 15 Hacking |
| `generic:probe` | 14 Port Scan |

**Unbekannte oder neue Angriffe** werden über die Funktion `get_categories(kind, service)` automatisch eingeordnet:

- Bruteforce/Login-Versuche → **18** (Brute-Force)
- Exploits → **15** (Hacking)
- Scans und Probes → **14** (Port Scan)
- Unbekannte Angriffsarten → **14** (Port Scan) + **15** (Hacking)
- plus dienstspezifisch: SSH → **22**, Telnet/IoT/ADB/MQTT/UPnP → **23**, HTTP → **21**

Schreibweisen werden vereinheitlicht, z. B. `MySQL`/`Redis`/`Postgres` → `db`, `https` → `http`, `brute_force`/`login_attempt` → `bruteforce`.

Die Zuordnungen kannst du im Skript in `CATEGORY_MAP` und `SERVICE_ALIASES` erweitern.

---

## Troubleshooting / FAQ

**Ich sehe `HTTP 429` im Log. Ist das schlimm?**
Nein. Das passiert in zwei Fällen:
1. Die IP wurde in den letzten **15 Minuten** schon von deinem Account gemeldet, z. B. von einer anderen deiner Nodes. Das Skript markiert die IP lokal als „gesehen“ und macht einfach weiter.
2. Dein **Tageslimit** ist erreicht. Das Skript bricht den Lauf dann sauber ab (`AbuseIPDB-Tageslimit erreicht`). Ab **00:00 UTC** (= 01:00 Uhr MEZ / 02:00 Uhr MESZ) geht es automatisch weiter. Passiert das öfter, `MAX_PER_RUN` senken oder das Intervall vergrößern (siehe [Tabelle](#abuseipdb-tageslimits--empfohlene-werte)).

**Mein Node64 läuft nicht auf Port 8080.**
In `/etc/node64-abuseipdb/config.env` den Wert `NODE64_PORT=...` anpassen. Siehe [Hinweis zum Port](#hinweis-zum-port-standard-8080).

**`Node64 nicht erreichbar (...): [Errno 111] Connection refused`**
Node64 läuft nicht oder lauscht auf einem anderen Port. Prüfen mit `sudo ss -tlnp` und ggf. `NODE64_PORT` anpassen.

**`Node64 lehnt den API-Key ab (HTTP 401)`**
`NODE64_KEY` falsch kopiert. In der Node64-Weboberfläche unter **System → API** nachsehen.

**`HTTP 401/403 - ABUSEIPDB_KEY ungültig?`**
AbuseIPDB-Key prüfen oder unter <https://www.abuseipdb.com/account/api> neu erstellen.

**Die Ausgabe ist leer bzw. es wird nichts gemeldet.**
- Steht im Log `Fertig: 0 Events`? Dann hat dein Honeypot64 gerade keine Events. Prüfe in der Node64-Weboberfläche, ob das **Honeypot64-Modul aktiv** ist und Angriffe angezeigt werden.
- Viele Events, aber alle `im Cooldown`? Dann wurden diese IPs bereits gemeldet. Alles in Ordnung.
- Viele `gefiltert`? Prüfe `REPORT_SCANS` und `EXCLUDE_KEYWORDS`.
- Im Cron gar keine Ausgabe? Prüfen, ob der Cronjob in der **root**-Crontab steht (`sudo crontab -l`) und ob der Pfad zu `python3` stimmt (`which python3`).

**Wann wird das Tageslimit zurückgesetzt?**
Jeden Tag um **00:00 UTC**.

**Wo sehe ich, was das Skript gemacht hat?**

```bash
tail -f /var/log/node64-abuseipdb.log
```

(Beenden mit `Strg+C`.)

**Ich möchte eine IP sofort erneut melden können / alles zurücksetzen.**
Die State-Datei löschen:

```bash
sudo rm /var/tmp/abuseipdb_seen.json
```

---

## Update

Deine Konfiguration liegt getrennt vom Skript. Ein Update überschreibt deshalb **keine** API-Keys:

```bash
cd node64-to-abuseipdb
git pull
sudo install -m 0755 node64-abuseipdb.py /usr/local/bin/node64-abuseipdb.py
```

Oder einfach erneut `sudo bash install.sh` ausführen und die Frage nach einer neuen Konfiguration mit **Nein** beantworten.

---

## Deinstallation

```bash
sudo crontab -e        # Zeile mit node64-abuseipdb.py entfernen
sudo rm /usr/local/bin/node64-abuseipdb.py
sudo rm -r /etc/node64-abuseipdb
sudo rm /var/tmp/abuseipdb_seen.json /var/log/node64-abuseipdb.log
```

---

## Lizenz

[MIT](LICENSE). Nutzung auf eigene Verantwortung. Melde nur Angriffe auf Systeme, die du selbst betreibst, und beachte die [Richtlinien von AbuseIPDB](https://www.abuseipdb.com/reporting-policy).

Dieses Projekt ist ein Community-Projekt und steht in keiner offiziellen Verbindung zu ipv64.net oder AbuseIPDB.


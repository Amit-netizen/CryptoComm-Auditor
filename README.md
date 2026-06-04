# CryptoComm-Auditor

**Cryptographic Integrity & Robustness Verifier for Embedded Firmware / IoT**

A command-line security auditing tool written in **Go** and **Bash** that inspects the cryptographic posture of IoT and embedded device deployments — TLS endpoint configuration, device filesystem secrets scanning, and MQTT Man-in-the-Middle defense simulation.

```
  ╔═══════════════════════════════════════════════════════╗
  ║       CryptoComm-Auditor  v1.0.0                     ║
  ║  Cryptographic Integrity & Robustness Verifier        ║
  ║  IoT / Embedded Device TLS Security Auditor           ║
  ╚═══════════════════════════════════════════════════════╝
```

---

## Features

### 1. TLS / SSL Endpoint Auditor (`tls-audit`)
Connects to any HTTPS/TLS endpoint using Go's `crypto/tls` directly and performs a full cryptographic posture audit:

| Check | What it detects |
|---|---|
| **Protocol version** | TLS 1.0/1.1 acceptance (deprecated), TLS 1.3 preference |
| **Cipher suite** | RC4, DES, 3DES, NULL, EXPORT ciphers; forward-secrecy absence |
| **Certificate expiry** | Expired, ≤14 days, ≤30 days warnings |
| **PKI chain** | Hostname/SAN mismatch, issuer chain, CA validity |
| **OCSP stapling** | Absence flagged (forces live revocation checks on clients) |
| **Perfect Forward Secrecy** | Detects ECDHE/DHE presence in negotiated cipher |

Severity levels: `CRITICAL` → `HIGH` → `MEDIUM` → `INFO` → `PASS`

### 2. Firmware / Config Security Scanner (`firmware-scan`)
A Bash script that walks a device filesystem and flags 8 vulnerability classes:

- **Hardcoded private keys** — PEM `BEGIN PRIVATE KEY` blocks in config files
- **Plaintext credentials** — password/secret/token/api_key in `.conf`, `.env`, `.yaml`, `.sh`
- **Weak/default passwords** — admin, password, 1234, changeme, root
- **World-readable sensitive files** — `.key`, `.pem`, `.crt`, `.p12`, `shadow`
- **Insecure protocols** — telnet, FTP, plain HTTP, unencrypted MQTT (port 1883)
- **SSH misconfigurations** — `PermitRootLogin yes`, `Protocol 1`
- **Deprecated TLS config** — SSLv3, TLSv1.0/1.1, RC4, 3DES, NULL cipher references
- **Certificate validation disabled** — `InsecureSkipVerify = true`, `verify_peer = false`

Outputs JSON consumed by the Go report engine for unified reporting.

### 3. MQTT-over-TLS MitM Defense Simulator (`mqtt-sim`)
Simulates device-to-cloud MQTT sessions across three security scenarios:

| Scenario | What it demonstrates |
|---|---|
| `valid` | Secure TLS 1.2+ with CA validation — message delivered |
| `mitm_simulation` | `InsecureSkipVerify=true` device — attack surface exposed |
| `cert_pinning` | SHA-256 fingerprint pinning via `VerifyConnection` — rogue cert blocked |

### 4. Mock HTTPS Server (`mock-server`)
Spins up a local TLS server for offline testing — point `tls-audit` at `localhost:8443`.

---

## Screenshots

### TLS 1.3 — Clean PASS on live endpoint
```bash
./auditor tls-audit -host google.com
```
![TLS 1.3 clean pass](screenshots/tls-1.3.png)

---

### Expired Certificate — CRITICAL finding
```bash
./auditor tls-audit -host expired.badssl.com -insecure
```
![Expired cert CRITICAL](screenshots/bad-ssl.png)

---

### Deprecated Protocol — TLS 1.0 detected (HIGH)
```bash
./auditor tls-audit -host tls-v1-0.badssl.com -port 1010 -insecure
```
![Deprecated TLS HIGH](screenshots/bad-ssl-deprecated.png)

---

### Firmware Scan — 18 findings (7 CRITICAL, 7 HIGH)
```bash
./auditor firmware-scan -path ./testdata/device-fs
```
![Firmware scan findings](screenshots/testdata-device.png)

---

### MQTT-over-TLS — Cert Pinning (SECURE + 2× BLOCKED)
```bash
./auditor mqtt-sim -broker test.mosquitto.org -port 8883
```
![MQTT cert pinning simulation](screenshots/mqtt-over-tls-simulation.png)

---

### Full Audit — Combined Report
```bash
./auditor full -host google.com -fsroot ./testdata/device-fs -json audit-report.json
```
![Full audit run 1](screenshots/full-audit-1.png)

---

### Full Audit — JSON Export
```bash
cat audit-report.json | python3 -m json.tool | head -60
```
![Full audit JSON output](screenshots/full-audit-2-3.png)

---

## Project Structure

```
cryptocomm-auditor/
├── cmd/auditor/main.go              # CLI entry point — tls-audit, firmware-scan, mqtt-sim, mock-server, full
├── internal/
│   ├── tls/auditor.go               # TLS/PKI audit engine (two-phase probe + cert chain inspection)
│   ├── mqtt/simulator.go            # MQTT-over-TLS simulator with SHA-256 cert pinning
│   └── report/report.go             # ANSI terminal renderer + JSON report exporter
├── scripts/
│   ├── firmware_audit.sh            # Bash device filesystem scanner (8 vuln categories)
│   └── gen_certs.sh                 # Self-signed CA + server cert generator
├── screenshots/                     # Evidence from live runs
├── go.mod
└── README.md
```

---

## Build & Run (Windows 11 / WSL2)

### Prerequisites
```bash
sudo apt update && sudo apt install -y golang-go openssl
```

### Build
```bash
git clone https://github.com/Amit-netizen/cryptocomm-auditor
cd cryptocomm-auditor
go build -o auditor ./cmd/auditor/
```

### Commands
```bash
# TLS audit any endpoint
./auditor tls-audit -host google.com
./auditor tls-audit -host expired.badssl.com -insecure
./auditor tls-audit -host tls-v1-0.badssl.com -port 1010 -insecure

# Firmware/config filesystem scan
./auditor firmware-scan -path ./testdata/device-fs

# MQTT TLS cert-pinning simulation
./auditor mqtt-sim -broker test.mosquitto.org -port 8883

# Local mock server (offline testing)
bash scripts/gen_certs.sh
./auditor mock-server &
./auditor tls-audit -host localhost -port 8443 -insecure

# Full audit with JSON export
./auditor full -host google.com -fsroot ./testdata/device-fs -json audit-report.json
```

---

## Technical Design

### TLS Audit Engine
Uses Go's `crypto/tls` directly — no third-party libraries. Two-phase scan: protocol probe (TLS 1.0/1.1 acceptance via `MinVersion`/`MaxVersion`) then full handshake inspection via `ConnectionState` (negotiated cipher suite, `PeerCertificates` chain, OCSP stapling).

### Firmware Scanner
Pure Bash — only `grep`, `find`, `stat`, `openssl`. Null-delimited `find -print0` traversal for binary-safe operation. JSON output consumed by the Go report engine.

### MQTT Simulator
Real TLS connections with configurable CA pool (mTLS-ready). Certificate pinning via `tls.Config.VerifyConnection` hook — SHA-256 public-key fingerprint comparison blocks rogue certs even when the CA chain is valid.

### JSON Report
Aggregates TLS, firmware, and MQTT findings with overall PASS/FAIL — enables CI/CD pipeline integration for embedded device security gates.

---

## CI Integration
```bash
# Exit non-zero on CRITICAL findings
./auditor firmware-scan -path ./device-fs -json report.json
CRITICALS=$(jq '.firmware_audit.findings | map(select(.severity=="CRITICAL")) | length' report.json)
[ "$CRITICALS" -eq 0 ] || exit 1
```

#!/usr/bin/env bash
# =============================================================================
# firmware_audit.sh — Device Filesystem Security Auditor
# CryptoComm-Auditor | Embedded / IoT Security Tooling
#
# Usage: ./firmware_audit.sh <device-fs-root>
# Output: JSON array of findings to stdout
#
# What it checks:
#   1. Hardcoded private keys (PEM blocks)
#   2. Plaintext passwords / secrets in config files
#   3. Weak SSH host key algorithms
#   4. World-readable sensitive files
#   5. Open ports in config files (telnet, FTP, HTTP without TLS)
#   6. Hard-coded IP addresses / credentials in scripts
#   7. Insecure protocol references (telnet, ftp, http://)
#   8. Default/common passwords
# =============================================================================

set -euo pipefail

FS_ROOT="${1:-.}"
FINDINGS=()

# ─── Helpers ──────────────────────────────────────────────────────────────────

add_finding() {
    local severity="$1"
    local type="$2"
    local file="$3"
    local detail="$4"
    # Escape double-quotes in detail
    detail="${detail//\"/\\\"}"
    file="${file//\"/\\\"}"
    FINDINGS+=("{\"severity\":\"${severity}\",\"type\":\"${type}\",\"file\":\"${file}\",\"detail\":\"${detail}\"}")
}

rel_path() {
    echo "${1#${FS_ROOT}/}"
}

# ─── 1. Hardcoded Private Keys ─────────────────────────────────────────────────

while IFS= read -r -d '' file; do
    if grep -qE '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----' "$file" 2>/dev/null; then
        add_finding "CRITICAL" "HARDCODED_PRIVATE_KEY" "$(rel_path "$file")" \
            "PEM private key block found embedded in file"
    fi
done < <(find "$FS_ROOT" -type f \( -name "*.conf" -o -name "*.cfg" -o -name "*.sh" \
    -o -name "*.py" -o -name "*.json" -o -name "*.yaml" -o -name "*.yml" \
    -o -name "*.env" -o -name "*.pem" -o -name "*.key" -o -name "*.txt" \) -print0 2>/dev/null)

# ─── 2. Plaintext Passwords in Config Files ────────────────────────────────────

PASSWORD_PATTERNS=(
    'password\s*=\s*[^$#\s]+'
    'passwd\s*=\s*[^$#\s]+'
    'secret\s*=\s*[^$#\s]+'
    'api_key\s*=\s*[^$#\s]+'
    'token\s*=\s*[^$#\s]+'
    'auth\s*=\s*[^$#\s]+'
    'PASS\s*=\s*[^$#\s]+'
    'SECRET\s*=\s*[^$#\s]+'
    'MQTT_PASSWORD\s*='
    'DB_PASSWORD\s*='
    'AWS_SECRET\s*='
)

while IFS= read -r -d '' file; do
    for pattern in "${PASSWORD_PATTERNS[@]}"; do
        if grep -qiE "$pattern" "$file" 2>/dev/null; then
            matched=$(grep -iEo "$pattern" "$file" | head -1 | cut -c1-60)
            add_finding "CRITICAL" "PLAINTEXT_CREDENTIAL" "$(rel_path "$file")" \
                "Pattern matched: ${matched}"
            break  # one finding per file is enough
        fi
    done
done < <(find "$FS_ROOT" -type f \( -name "*.conf" -o -name "*.cfg" -o -name "*.env" \
    -o -name "*.ini" -o -name "*.yaml" -o -name "*.yml" -o -name "*.json" \
    -o -name "*.sh" -o -name "*.py" -o -name "*.properties" \) -print0 2>/dev/null)

# ─── 3. Default / Weak Passwords ──────────────────────────────────────────────

WEAK_PASSWORDS=("admin" "password" "1234" "12345" "root" "toor" "test" "default" "changeme" "pass123")

while IFS= read -r -d '' file; do
    for weak in "${WEAK_PASSWORDS[@]}"; do
        if grep -qiE "(password|passwd|pass)\s*[=:]\s*[\"']?${weak}[\"']?" "$file" 2>/dev/null; then
            add_finding "CRITICAL" "WEAK_DEFAULT_PASSWORD" "$(rel_path "$file")" \
                "Weak/default password detected: '${weak}'"
            break
        fi
    done
done < <(find "$FS_ROOT" -type f -print0 2>/dev/null)

# ─── 4. World-Readable Sensitive Files ────────────────────────────────────────

SENSITIVE_PATTERNS=("*.key" "*.pem" "*.crt" "*.p12" "*.pfx" "id_rsa" "id_ecdsa" ".htpasswd" "shadow" "passwd")

for pattern in "${SENSITIVE_PATTERNS[@]}"; do
    while IFS= read -r -d '' file; do
        # Check if world-readable (others read bit set)
        if [[ -f "$file" ]] && [[ "$(stat -c '%a' "$file" 2>/dev/null)" =~ [4567]$ ]]; then
            add_finding "HIGH" "WORLD_READABLE_SENSITIVE" "$(rel_path "$file")" \
                "Permissions: $(stat -c '%a' "$file") — sensitive file is world-readable"
        fi
    done < <(find "$FS_ROOT" -name "$pattern" -type f -print0 2>/dev/null)
done

# ─── 5. Insecure Protocol References ──────────────────────────────────────────

while IFS= read -r -d '' file; do
    # Telnet
    if grep -qiE 'telnet://|telnet\s+[0-9]' "$file" 2>/dev/null; then
        add_finding "HIGH" "INSECURE_PROTOCOL" "$(rel_path "$file")" \
            "Telnet reference found — use SSH instead"
    fi
    # Plain HTTP (not HTTPS)
    if grep -qE 'http://[^/]' "$file" 2>/dev/null; then
        matched=$(grep -oE 'http://[^ "'"'"'>]+' "$file" | head -1 | cut -c1-80)
        add_finding "MEDIUM" "UNENCRYPTED_HTTP" "$(rel_path "$file")" \
            "Plain HTTP endpoint: ${matched}"
    fi
    # FTP
    if grep -qiE 'ftp://|vsftpd|proftpd' "$file" 2>/dev/null; then
        add_finding "HIGH" "INSECURE_PROTOCOL" "$(rel_path "$file")" \
            "FTP reference found — use SFTP/SCP instead"
    fi
    # MQTT without TLS (port 1883)
    if grep -qE '(mqtt://|port\s*[:=]\s*1883\b|1883)' "$file" 2>/dev/null; then
        add_finding "HIGH" "UNENCRYPTED_MQTT" "$(rel_path "$file")" \
            "MQTT port 1883 (no TLS) detected — use port 8883 with TLS"
    fi
done < <(find "$FS_ROOT" -type f \( -name "*.conf" -o -name "*.cfg" -o -name "*.yaml" \
    -o -name "*.yml" -o -name "*.sh" -o -name "*.py" -o -name "*.json" \) -print0 2>/dev/null)

# ─── 6. SSH Configuration Weaknesses ──────────────────────────────────────────

while IFS= read -r -d '' sshconf; do
    if grep -qiE '^\s*PermitRootLogin\s+yes' "$sshconf" 2>/dev/null; then
        add_finding "HIGH" "SSH_ROOT_LOGIN" "$(rel_path "$sshconf")" \
            "PermitRootLogin yes — root SSH login is enabled"
    fi
    if grep -qiE '^\s*PasswordAuthentication\s+yes' "$sshconf" 2>/dev/null; then
        add_finding "MEDIUM" "SSH_PASSWORD_AUTH" "$(rel_path "$sshconf")" \
            "PasswordAuthentication yes — prefer key-based authentication"
    fi
    if grep -qiE '^\s*Protocol\s+1' "$sshconf" 2>/dev/null; then
        add_finding "CRITICAL" "SSH_PROTOCOL_V1" "$(rel_path "$sshconf")" \
            "SSH Protocol 1 enabled — insecure, use Protocol 2 only"
    fi
    if ! grep -qiE '^\s*HostKey.*ecdsa|^\s*HostKey.*ed25519' "$sshconf" 2>/dev/null; then
        if grep -qiE '^\s*HostKey' "$sshconf" 2>/dev/null; then
            add_finding "MEDIUM" "SSH_WEAK_HOST_KEY" "$(rel_path "$sshconf")" \
                "No ECDSA/Ed25519 host key configured — prefer modern key types"
        fi
    fi
done < <(find "$FS_ROOT" -name "sshd_config" -o -name "ssh_config" -print0 2>/dev/null | tr '\n' '\0')

# ─── 7. TLS/SSL Configuration Issues ──────────────────────────────────────────

while IFS= read -r -d '' file; do
    if grep -qiE 'SSLv2|SSLv3|TLSv1\.0|TLSv1\.1' "$file" 2>/dev/null; then
        matched=$(grep -iEo 'SSLv2|SSLv3|TLSv1\.0|TLSv1\.1' "$file" | head -1)
        add_finding "HIGH" "DEPRECATED_TLS_VERSION" "$(rel_path "$file")" \
            "Deprecated TLS/SSL version referenced: ${matched}"
    fi
    if grep -qiE 'RC4|DES|3DES|NULL|EXPORT|MD5' "$file" 2>/dev/null; then
        matched=$(grep -iEo 'RC4|DES|3DES|NULL|EXPORT|MD5' "$file" | head -1)
        add_finding "HIGH" "WEAK_CIPHER_CONFIG" "$(rel_path "$file")" \
            "Weak cipher referenced: ${matched}"
    fi
    if grep -qiE 'verify_peer\s*=\s*false|InsecureSkipVerify\s*=\s*true|ssl_verify\s*=\s*0|check_hostname\s*=\s*[Ff]alse' "$file" 2>/dev/null; then
        add_finding "CRITICAL" "TLS_VERIFY_DISABLED" "$(rel_path "$file")" \
            "TLS certificate verification disabled — vulnerable to MitM attacks"
    fi
done < <(find "$FS_ROOT" -type f \( -name "*.conf" -o -name "*.cfg" -o -name "*.yaml" \
    -o -name "*.yml" -o -name "*.py" -o -name "*.json" -o -name "*.sh" \) -print0 2>/dev/null)

# ─── 8. Hard-coded IP Addresses / Endpoints ───────────────────────────────────

while IFS= read -r -d '' file; do
    if grep -qE '\b(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' "$file" 2>/dev/null; then
        matched=$(grep -oE '\b(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9]+\.[0-9]+\b' "$file" | head -1)
        add_finding "MEDIUM" "HARDCODED_INTERNAL_IP" "$(rel_path "$file")" \
            "Hard-coded internal IP: ${matched} — use DNS / env vars"
    fi
done < <(find "$FS_ROOT" -type f \( -name "*.conf" -o -name "*.cfg" -o -name "*.yaml" \
    -o -name "*.sh" -o -name "*.py" \) -print0 2>/dev/null)

# ─── Output JSON ──────────────────────────────────────────────────────────────

printf '[\n'
for i in "${!FINDINGS[@]}"; do
    if [[ $i -lt $((${#FINDINGS[@]} - 1)) ]]; then
        printf '  %s,\n' "${FINDINGS[$i]}"
    else
        printf '  %s\n' "${FINDINGS[$i]}"
    fi
done
printf ']\n'

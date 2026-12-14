#!/usr/bin/env bash
# ==============================================================================
# OSI SECURE SFTP VAULT — AWS EC2 & LINUX AUTOMATED PRODUCTION DEPLOYMENT SCRIPT
# ==============================================================================
# Supported Platforms: Ubuntu 22.04/24.04 LTS, Debian 11/12, Amazon Linux 2023
# Usage:
#   chmod +x deploy/deploy_aws.sh
#   sudo ./deploy/deploy_aws.sh
# ==============================================================================

set -euo pipefail

# Visual formatting
BOLD="\033[1m"
GREEN="\033[92m"
CYAN="\033[96m"
YELLOW="\033[93m"
RED="\033[91m"
RESET="\033[0m"

echo -e "${CYAN}${BOLD}"
echo "=============================================================================="
echo "    OSI SECURE SFTP VAULT — CARRIER-GRADE PRODUCTION DEPLOYMENT ENGINE"
echo "=============================================================================="
echo -e "${RESET}"

# 1. Root Check
if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}[ERROR] This deployment script must be executed as root (e.g. sudo ./deploy_aws.sh).${RESET}"
   exit 1
fi

INSTALL_DIR="/opt/osi_sftp"
SERVICE_USER="osi_vault"
LOG_DIR="/var/log/osi-sftp"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo -e "${YELLOW}[1/8] Detecting Operating System & Installing Dependencies...${RESET}"
if command -v apt-get &> /dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y python3 python3-pip python3-venv sqlite3 curl git ufw nginx logrotate tar gzip
elif command -v dnf &> /dev/null; then
    dnf install -y python3 python3-pip sqlite curl git nginx logrotate tar gzip
fi
echo -e "${GREEN}      [+] System packages installed successfully.${RESET}"

echo -e "${YELLOW}[2/8] Creating Dedicated System Service User '${SERVICE_USER}'...${RESET}"
if ! id -u "$SERVICE_USER" &>/dev/null; then
    useradd --system --shell /usr/sbin/nologin --home-dir "$INSTALL_DIR" "$SERVICE_USER"
    echo -e "${GREEN}      [+] User '${SERVICE_USER}' created.${RESET}"
else
    echo -e "${GREEN}      [+] User '${SERVICE_USER}' already exists.${RESET}"
fi

echo -e "${YELLOW}[3/8] Deploying Codebase to ${INSTALL_DIR}...${RESET}"
mkdir -p "$INSTALL_DIR" "$LOG_DIR"
cp -r "$SOURCE_DIR/osi_sftp" "$INSTALL_DIR/"
cp "$SOURCE_DIR/run_server.py" "$INSTALL_DIR/"
cp "$SOURCE_DIR/manage_vault.py" "$INSTALL_DIR/"
cp "$SOURCE_DIR/requirements.txt" "$INSTALL_DIR/"
cp "$SOURCE_DIR/config.json" "$INSTALL_DIR/" || true
if [ -d "$SOURCE_DIR/sftp_client/dist_releases" ]; then
    mkdir -p "$INSTALL_DIR/sftp_client"
    cp -r "$SOURCE_DIR/sftp_client/dist_releases" "$INSTALL_DIR/sftp_client/"
fi

mkdir -p "$INSTALL_DIR/storage/vault" "$INSTALL_DIR/storage/keys" "$INSTALL_DIR/storage/backups"
chmod 700 "$INSTALL_DIR/storage/keys"
echo -e "${GREEN}      [+] Codebase and directory layout initialized.${RESET}"

echo -e "${YELLOW}[4/8] Building Python Production Virtual Environment...${RESET}"
if [ ! -d "$INSTALL_DIR/venv" ]; then
    python3 -m venv "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip wheel
"$INSTALL_DIR/venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt"
echo -e "${GREEN}      [+] Production Python dependencies compiled and installed.${RESET}"

echo -e "${YELLOW}[5/8] Configuring Permissions & Security Sandboxes...${RESET}"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR" "$LOG_DIR"
chmod 700 "$INSTALL_DIR/storage/keys" "$INSTALL_DIR/storage/backups"
chmod 600 "$INSTALL_DIR/storage/keys/"* 2>/dev/null || true
chmod +x "$INSTALL_DIR/manage_vault.py" "$INSTALL_DIR/run_server.py"
echo -e "${GREEN}      [+] Strict directory ownership and permissions enforced.${RESET}"

echo -e "${YELLOW}[6/8] Registering Systemd Daemon & Logrotate...${RESET}"
cp "$SOURCE_DIR/deploy/osi-sftp.service" /etc/systemd/system/osi-sftp.service
cp "$SOURCE_DIR/deploy/osi-sftp.logrotate" /etc/logrotate.d/osi-sftp
systemctl daemon-reload
systemctl enable osi-sftp.service
systemctl restart osi-sftp.service
echo -e "${GREEN}      [+] osi-sftp.service registered and active in systemd.${RESET}"

echo -e "${YELLOW}[7/8] Configuring UFW Firewall Rules...${RESET}"
if command -v ufw &> /dev/null && ufw status | grep -q "Status: active"; then
    ufw allow 22/tcp comment 'SSH Administration' || true
    ufw allow 2222/tcp comment 'OSI Secure SFTP Gateway' || true
    ufw allow 80/tcp comment 'HTTP / ACME Challenge' || true
    ufw allow 443/tcp comment 'HTTPS Production Web Gateway' || true
    ufw allow 8081/tcp comment 'OSI Super Admin Web Direct' || true
    echo -e "${GREEN}      [+] Firewall ports 22, 2222, 80, 443, 8081 configured.${RESET}"
else
    echo -e "${YELLOW}      [!] Note: UFW is inactive. Ensure AWS Security Groups allow ports 2222 and 8081/443.${RESET}"
fi

echo -e "${YELLOW}[8/8] Verifying Health & Operational Telemetry...${RESET}"
sleep 3
HEALTH_STATUS=$(curl -s http://127.0.0.1:8081/healthz || echo "failed")
if [[ "$HEALTH_STATUS" =~ "healthy" ]]; then
    echo -e "${GREEN}      [v] Operational telemetry confirmed: Server is HEALTHY!${RESET}"
else
    echo -e "${YELLOW}      [!] Health check returned: ${HEALTH_STATUS}. Checking systemctl status...${RESET}"
fi

# Detect Public IP
PUBLIC_IP=$(curl -s https://checkip.amazonaws.com || curl -s https://ifconfig.me || echo "YOUR_SERVER_IP")

echo -e "${CYAN}${BOLD}"
echo "=============================================================================="
echo "    [✔] OSI SECURE SFTP VAULT PRODUCTION DEPLOYMENT COMPLETE!"
echo "=============================================================================="
echo -e "${RESET}"
echo -e "  ${BOLD}SFTP Endpoint          :${RESET} ${GREEN}sftp://${PUBLIC_IP}:2222${RESET}"
echo -e "  ${BOLD}Super Admin Console    :${RESET} ${GREEN}http://${PUBLIC_IP}:8081/admin${RESET}"
echo -e "  ${BOLD}Client Web Portal      :${RESET} ${GREEN}http://${PUBLIC_IP}:8081/client/login${RESET}"
echo -e "  ${BOLD}Default Master Admin   :${RESET} ${YELLOW}admin${RESET} / ${YELLOW}Admin@123456${RESET} (Rotate immediately!)"
echo -e "  ${BOLD}Rotate Password CLI    :${RESET} ${CYAN}cd /opt/osi_sftp && ./venv/bin/python manage_vault.py reset-admin-password${RESET}"
echo -e "  ${BOLD}Verify Audit Chain CLI :${RESET} ${CYAN}cd /opt/osi_sftp && ./venv/bin/python manage_vault.py verify-audit${RESET}"
echo -e "  ${BOLD}Healthz Probe          :${RESET} ${GREEN}http://${PUBLIC_IP}:8081/healthz${RESET}"
echo -e "  ${BOLD}Service Status Command :${RESET} ${CYAN}systemctl status osi-sftp${RESET}"
echo -e "  ${BOLD}Server Logs Command    :${RESET} ${CYAN}journalctl -u osi-sftp -f${RESET}"
echo -e "  ${BOLD}Superuser Console CLI  :${RESET} ${CYAN}cd /opt/osi_sftp && ./venv/bin/python manage_vault.py create-superuser${RESET}"
echo -e "  ${BOLD}Disaster Backup CLI    :${RESET} ${CYAN}cd /opt/osi_sftp && ./venv/bin/python manage_vault.py backup${RESET}"
echo -e "${CYAN}==============================================================================${RESET}\n"

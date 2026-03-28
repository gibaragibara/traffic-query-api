#!/bin/bash
# Traffic Query API - Install Script
# Run on your VPS: bash install.sh

set -e

APP_NAME="traffic-query-api"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/traffic-query-api"
CONFIG_FILE="${CONFIG_DIR}/config.json"
SERVICE_FILE="/etc/systemd/system/${APP_NAME}.service"

echo "=== Building ${APP_NAME} ==="
go build -o ${APP_NAME} .

echo "=== Installing binary ==="
sudo cp ${APP_NAME} ${INSTALL_DIR}/
sudo chmod +x ${INSTALL_DIR}/${APP_NAME}

echo "=== Creating config ==="
sudo mkdir -p ${CONFIG_DIR}

if [ ! -f "${CONFIG_FILE}" ]; then
    ADMIN_TOKEN=$(head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 32)
    sudo tee ${CONFIG_FILE} > /dev/null <<EOF
{
    "listen": 9876,
    "admin_token": "${ADMIN_TOKEN}",
    "tokens": {}
}
EOF
    sudo chmod 600 ${CONFIG_FILE}
    echo ""
    echo ">>> Admin Token: ${ADMIN_TOKEN}"
    echo ">>> Config: ${CONFIG_FILE}"
else
    echo "Config already exists at ${CONFIG_FILE}, skipping."
fi

echo "=== Creating systemd service ==="
sudo tee ${SERVICE_FILE} > /dev/null <<EOF
[Unit]
Description=Traffic Query API
After=network.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/${APP_NAME} -config ${CONFIG_FILE}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable ${APP_NAME}
sudo systemctl restart ${APP_NAME}

echo ""
echo "=== Done! ==="
echo "Service: systemctl status ${APP_NAME}"
echo "Logs:    journalctl -u ${APP_NAME} -f"
echo ""
echo "=== Usage ==="
echo ""
echo "1) Generate a token for someone (only allows port 8080):"
echo "   curl 'http://IP:9876/api/admin/token/generate?token=ADMIN_TOKEN&ports=8080'"
echo ""
echo "2) Give that token to the user, they can only query their port:"
echo "   curl 'http://IP:9876/api/traffic?port=8080&token=USER_TOKEN'"
echo ""
echo "3) List all tokens:    curl 'http://IP:9876/api/admin/token/list?token=ADMIN_TOKEN'"
echo "4) Delete a token:     curl 'http://IP:9876/api/admin/token/delete?token=ADMIN_TOKEN&delete=USER_TOKEN'"
echo "5) Admin query all:    curl 'http://IP:9876/api/traffic/all?token=ADMIN_TOKEN'"

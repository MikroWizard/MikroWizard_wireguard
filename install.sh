#!/bin/bash
# MikroWG Public Installer
# Pulls the official WireGuard Agent from Docker Hub and configures it.

set -e

if [ "$EUID" -ne 0 ]; then
    echo "Error: Please run as root (use sudo)."
    exit 1
fi

if [ ! -d "/opt/mikrowizard" ]; then
    echo "Error: MikroWizard core directory (/opt/mikrowizard) not found. Please install MikroWizard first."
    exit 1
fi

# Kernel Module Check
if ! lsmod | grep -q wireguard; then
    echo "WireGuard kernel module not found. Attempting to install..."
    modprobe wireguard || { 
        apt-get update && apt-get install -y wireguard && modprobe wireguard 
    } || {
        echo "Error: Could not load wireguard module. Please ensure wireguard-tools is installed."
        exit 1
    }
fi

WG_DIR="/opt/mikrowizard/wireguard"
mkdir -p "$WG_DIR"

# Config prompts
echo "--- MikroWG Configuration ---"
read -p "Listen Port [51820]: " PORT; PORT=${PORT:-51820}
read -p "VPN Subnet [10.8.0.0/24]: " SUBNET; SUBNET=${SUBNET:-10.8.0.0/24}
read -p "Public Endpoint (IP/DDNS): " EXT_IP; EXT_IP=${EXT_IP:-"CHANGE_ME"}
read -p "DNS [1.1.1.1]: " DNS; DNS=${DNS:-"1.1.1.1"}
read -p "MTU [1420]: " MTU; MTU=${MTU:-"1420"}

echo "Pulling latest MikroWG Agent from Docker Hub..."
docker pull mikrowizard/wireguard-addon:latest

echo "Starting container..."
docker stop mikrowizard-wireguard >/dev/null 2>&1 || true
docker rm mikrowizard-wireguard >/dev/null 2>&1 || true

docker run -d --name=mikrowizard-wireguard --network=host \
  --privileged --cap-add=NET_ADMIN --cap-add=SYS_MODULE \
  -v "$WG_DIR":/config \
  -e WG_PORT="$PORT" \
  -e WG_SUBNET="$SUBNET" \
  -e WG_ENDPOINT="$EXT_IP" \
  -e WG_DNS="$DNS" \
  -e WG_MTU="$MTU" \
  --restart=unless-stopped \
  mikrowizard/wireguard-addon:latest

# Health poll
echo -n "Waiting for MikroWG Agent to initialize..."
MAX_RETRIES=30
COUNT=0
until curl -s http://127.0.0.1:8000/health > /dev/null; do
    sleep 2
    echo -n "."
    COUNT=$((COUNT+1))
    if [ $COUNT -ge $MAX_RETRIES ]; then
        echo -e "\nError: Agent failed to start within 60 seconds."
        docker logs mikrowizard-wireguard
        exit 1
    fi
done
echo " Online!"

# Update MikroWizard global config
TOKEN=$(cat "$WG_DIR/addon_token" | tr -d '\n')
PUBKEY=$(cat "$WG_DIR/public.key" | tr -d '\n')

if [ -f "/opt/mikrowizard/server-conf.json" ]; then
    echo "Integrating with MikroWizard server config..."
    jq ". += {wireguard_enabled: true, wireguard_subnet: \"$SUBNET\", wireguard_token: \"$TOKEN\", wireguard_server_pubkey: \"$PUBKEY\"}" /opt/mikrowizard/server-conf.json > /tmp/server.json
    mv /tmp/server.json /opt/mikrowizard/server-conf.json
    
    if [ "$(docker container inspect -f '{{.State.Running}}' mikroman 2>/dev/null)" == "true" ]; then
        echo "Reloading MikroWizard server..."
        docker exec mikroman touch reload || echo "Error: Failed to reload mikroman container."
    else
        echo "Error: mikroman container is not running. Could not auto-reload server."
    fi
else
    echo "Warning: /opt/mikrowizard/server-conf.json not found. Skipping auto-integration."
fi

echo "---"
echo "Success! MikroWG is running."
echo "API Token: $TOKEN"
echo "Public Key: $PUBKEY"

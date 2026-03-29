import os, subprocess, asyncio, secrets, logging, json, ipaddress, traceback, io, time
from typing import List, Optional, Dict, Any
from enum import Enum
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
import qrcode
from contextlib import asynccontextmanager

# --- Configuration ---
CONFIG_DIR = "/config"
INTERFACE = "wg0"
CONFIG_PATH = f"{CONFIG_DIR}/{INTERFACE}.conf"
PRIVATE_KEY_PATH = f"{CONFIG_DIR}/private.key"
PUBLIC_KEY_PATH = f"{CONFIG_DIR}/public.key"
TOKEN_FILE = f"{CONFIG_DIR}/addon_token"
CLIENT_STATE_FILE = f"{CONFIG_DIR}/client_state.json"
POSTUP_SCRIPT = f"{CONFIG_DIR}/postup.sh"
SERVER_META_FILE = f"{CONFIG_DIR}/server_meta.json"
DEFAULT_MTU = os.getenv("WG_MTU", "1420")
DEFAULT_DNS = os.getenv("WG_DNS", "1.1.1.1")
DEFAULT_PORT = os.getenv("WG_PORT", "51820")

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

wg_lock = asyncio.Lock()

# --- Live Bandwidth State ---
live_speeds: Dict[str, Any] = {"server": {"rx": 0, "tx": 0}}
prev_counters: Dict[str, Any] = {"server": {"rx": 0.0, "tx": 0.0, "time": 0.0}}

async def bandwidth_poller():
    while True:
        try:
            now = time.time()
            # 1. Server Stats
            try:
                with open(f"/sys/class/net/{INTERFACE}/statistics/rx_bytes") as f: s_rx = int(f.read().strip())
                with open(f"/sys/class/net/{INTERFACE}/statistics/tx_bytes") as f: s_tx = int(f.read().strip())
            except: s_rx, s_tx = 0, 0
            
            p_s = prev_counters["server"]
            dt = now - p_s["time"] if p_s["time"] > 0 else 1.0
            live_speeds["server"] = {"rx": max(0, int((s_rx - p_s["rx"]) / dt)), "tx": max(0, int((s_tx - p_s["tx"]) / dt))}
            prev_counters["server"] = {"rx": s_rx, "tx": s_tx, "time": now}

            # 2. Peer Stats
            dump = run_command(["wg", "show", INTERFACE, "transfer"], check=False)
            if dump:
                for line in dump.splitlines():
                    parts = line.split('\t')
                    if len(parts) >= 3:
                        pk, rx, tx = parts[0], int(parts[1]), int(parts[2])
                        if pk not in prev_counters: prev_counters[pk] = {"rx": 0, "tx": 0, "time": 0}
                        p_p = prev_counters[pk]
                        dt = now - p_p["time"] if p_p["time"] > 0 else 1.0
                        
                        if pk not in live_speeds: live_speeds[pk] = {"rx": 0, "tx": 0}
                        live_speeds[pk]["rx"] = max(0, int((rx - p_p["rx"]) / dt))
                        live_speeds[pk]["tx"] = max(0, int((tx - p_p["tx"]) / dt))
                        
                        prev_counters[pk] = {"rx": rx, "tx": tx, "time": now}
        except Exception as e:
            pass # Suppress to avoid log flooding
            
        await asyncio.sleep(1.0)

@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(bandwidth_poller())
    yield
    task.cancel()

app = FastAPI(title="MikroWizard VPN Agent", version="7.5 Pro Master", lifespan=lifespan)

@app.exception_handler(Exception)
async def debug_exception_handler(request: Request, exc: Exception):
    error_msg = "".join(traceback.format_exception(None, exc, exc.__traceback__))
    logger.error(f"CRITICAL ERROR: {error_msg}")
    return JSONResponse(status_code=500, content={"detail": "Internal Error", "trace": str(exc)})

# --- Models ---
class ClientNatMode(str, Enum):
    OFF = "off"
    FULL = "full"
    SPLIT = "split"

class ServerConfig(BaseModel):
    address: str 
    listen_port: int = 51820
    private_key: str
    interface: str = "eth0"
    dns: str = DEFAULT_DNS
    mtu: int = int(DEFAULT_MTU)
    endpoint: Optional[str] = None

class Peer(BaseModel):
    pubkey: str
    allowed_ips: str 
    endpoint: Optional[str] = None
    nat_mode: ClientNatMode = ClientNatMode.OFF
    split_targets: List[str] = []
    persistent_keepalive: int = 25
    enabled: bool = True
    dns: Optional[str] = None
    mtu: Optional[int] = None
    custom_interface: Optional[str] = None

class FlushRequest(BaseModel):
    wipe_database: bool = False

class PeerToggle(BaseModel):
    pubkey: str
    enabled: bool

class KeyResponse(BaseModel):
    private_key: str
    public_key: str

class PeerStats(BaseModel):
    last_handshake: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_speed: int = 0
    tx_speed: int = 0
    nat_mode: str = "off"
    enabled: bool = True
    allowed_ips: str = ""

class ServerStats(BaseModel):
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_speed: int = 0
    tx_speed: int = 0

class LiveStatusResponse(BaseModel):
    server: ServerStats
    peers: Dict[str, PeerStats]

# --- Core Logic ---
def get_default_interface():
    try:
        res = subprocess.run("ip route show default | awk '/default/ {print $5}'", shell=True, capture_output=True, text=True)
        iface = res.stdout.strip()
        if iface and iface != INTERFACE: return iface
        res = subprocess.run("ip -o link show | grep 'UP' | awk -F': ' '{print $2}'", shell=True, capture_output=True, text=True)
        for line in res.stdout.splitlines():
            line = line.strip()
            if any(x in line for x in ['lo', 'docker', 'wg', 'br-']): continue
            return line
        return "eth0"
    except: return "eth0"

def run_command(cmd: List[str], check=True, input_text=None):
    try:
        logger.info(f"Exec: {' '.join(cmd)}")
        result = subprocess.run(cmd, check=check, capture_output=True, text=True, input=input_text)
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        logger.error(f"Cmd failed: {e.stderr}")
        raise Exception(f"Command Error: {e.stderr}")

def get_token():
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE) as f: return f.read().strip()
    env_token = os.environ.get("VPN_API_SECRET")
    if env_token: return env_token
    raise Exception("Security Error: No API token configured.")

def manage_nat_rule(action: str, client_ip: str, mode: str, targets: List[str], custom_iface: str = None):
    out_if = custom_iface or get_default_interface()
    flag = "-I" if action == "add" else "-D"
    # Index: 0, 1, 2, 3 (-I/-D), 4, 5, 6
    base = ["iptables", "-t", "nat", flag, "POSTROUTING", "-s", client_ip]
    if out_if: base += ["-o", out_if]
    base += ["-j", "MASQUERADE"]
    
    # Corrected slicing: base[:7] includes ["iptables", "-t", "nat", flag, "POSTROUTING", "-s", client_ip]
    # This ensures the source flag and its IP stay together before we inject the destination target.
    rules = [base] if mode == "full" else [base[:7] + ["-d", t] + base[7:] for t in targets] if mode == "split" else []
    
    for cmd in rules:
        try:
            if action == "add":
                check_cmd = [c if c != "-I" else "-C" for c in cmd]
                if subprocess.run(check_cmd, capture_output=True).returncode == 0:
                    logger.info(f"NAT Rule already exists, skipping: {' '.join(cmd)}")
                    continue
            run_command(cmd, check=False)
        except: pass

def apply_base_hardening():
    """Applies sysctl and high-priority firewall rules (Forward/Input/MSS)"""
    try:
        # IP Forwarding & Routing security
        for sysctl_cmd in [
            "echo 1 > /proc/sys/net/ipv4/ip_forward",
            "echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter",
            "echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter",
            f"echo 0 > /proc/sys/net/ipv4/conf/{INTERFACE}/rp_filter"
        ]:
            res = subprocess.run(sysctl_cmd, shell=True, capture_output=True, text=True)
            if res.returncode != 0:
                logger.warning(f"Failed to set kernel parameter ({sysctl_cmd.split()[-1]}): {res.stderr.strip()}. Is container --privileged?")
        
        # High-priority rules (using -C to check first)
        rules = [
            f"INPUT -i {INTERFACE} -j ACCEPT",
            f"FORWARD -i {INTERFACE} -j ACCEPT",
            f"FORWARD -o {INTERFACE} -j ACCEPT",
            "FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT"
        ]
        for r in rules:
            try:
                if subprocess.run(f"iptables -C {r}", shell=True, capture_output=True).returncode != 0:
                    subprocess.run(f"iptables -I {r.split()[0]} 1 {' '.join(r.split()[1:])}", shell=True)
                else:
                    logger.debug(f"Firewall rule already exists: {r}")
            except: pass

        # Mangle rule for MSS Clamping
        try:
            mangle_rule = "FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
            if subprocess.run(f"iptables -t mangle -C {mangle_rule}", shell=True, capture_output=True).returncode != 0:
                subprocess.run(f"iptables -t mangle -I FORWARD 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", shell=True)
        except: pass

        return True
    except Exception as e:
        logger.error(f"Hardening Fail: {e}")
        return False

def sync_peer_rules():
    """Restores all NAT and kernel rules for peers from client_state.json"""
    if not os.path.exists(CLIENT_STATE_FILE): return
    try:
        with open(CLIENT_STATE_FILE) as f: state = json.load(f)
        for pk, p in state.items():
            if not p.get("enabled", True): continue
            # Kernel Peer
            run_command(["wg", "set", INTERFACE, "peer", pk, "allowed-ips", p['allowed_ips'], "persistent-keepalive", str(p.get('persistent_keepalive', 25))], check=False)
            # NAT Rules
            manage_nat_rule("add", p['allowed_ips'], p['mode'], p['targets'], p.get('custom_interface'))
    except Exception as e:
        logger.error(f"Sync Rules Fail: {e}")

def ensure_postup_script():
    iface = get_default_interface() or "eth0"
    script = f"""#!/bin/bash
# VPN Infrastructure Restart Script
LOG_FILE="{CONFIG_DIR}/postup.log"
{{
echo "[$(date)] PostUp started"
echo "--- Interface Status ---"
ip addr show {INTERFACE} || true
wg show {INTERFACE} || true

# Kernel Parameters (Docker-safe echo)
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/{INTERFACE}/rp_filter

echo "--- Applying Firewall Rules ---"

# Priority Firewall Rules (Idempotent)
iptables -C INPUT -i {INTERFACE} -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i {INTERFACE} -j ACCEPT
iptables -C FORWARD -i {INTERFACE} -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i {INTERFACE} -j ACCEPT
iptables -C FORWARD -o {INTERFACE} -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o {INTERFACE} -j ACCEPT
iptables -C FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -I FORWARD 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# Sync Peer Rules from State
python3 -c "
import json, os, subprocess
def run(cmd): subprocess.run(cmd, shell=True, stderr=subprocess.DEVNULL)
if os.path.exists('{CLIENT_STATE_FILE}'):
    try:
        with open('{CLIENT_STATE_FILE}') as f: data = json.load(f)
        for pk, cfg in data.items():
            if not cfg.get('enabled', True): continue
            cip = cfg.get('allowed_ips', '').split(',')[0]
            m, oif = cfg.get('mode', 'off'), cfg.get('custom_interface') or '{iface}'
            ts = ['0.0.0.0/0'] if m == 'full' else cfg.get('targets', []) if m == 'split' else []
            for t in ts:
                dst = f'-d {{t}}' if t != '0.0.0.0/0' else ''
                # Idempotent NAT Injection
                check = f'iptables -t nat -C POSTROUTING -s {{cip}} {{dst}} -o {{oif}} -j MASQUERADE'.replace('  ', ' ')
                add = f'iptables -t nat -I POSTROUTING 1 -s {{cip}} {{dst}} -o {{oif}} -j MASQUERADE'.replace('  ', ' ')
                if subprocess.call(check, shell=True, stderr=subprocess.DEVNULL) != 0:
                     subprocess.run(add, shell=True)
    except Exception as e: print(f'PostUp Error: {{e}}')
"
}} >> "$LOG_FILE" 2>&1
"""
    with open(POSTUP_SCRIPT, "w") as f: f.write(script)
    os.chmod(POSTUP_SCRIPT, 0o755)

def check_and_generate_identity():
    if not os.path.exists(PRIVATE_KEY_PATH) or os.path.getsize(PRIVATE_KEY_PATH) == 0:
        priv = run_command(["wg", "genkey"])
        pub = run_command(["wg", "pubkey"], input_text=priv)
        with open(PRIVATE_KEY_PATH, "w") as f: f.write(priv)
        with open(PUBLIC_KEY_PATH, "w") as f: f.write(pub)
    if not os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE, "w") as f: f.write(secrets.token_hex(32))

def check_and_generate_config():
    if not os.path.exists(CONFIG_PATH):
        port = os.getenv("WG_PORT", "51820")
        sub_str = os.getenv("WG_SUBNET", "10.8.0.0/24")
        sub = ipaddress.ip_network(sub_str)
        sip = f"{sub.network_address + 1}/{sub.prefixlen}"
        with open(PRIVATE_KEY_PATH) as f: pk = f.read().strip()
        post_down = f"iptables -D INPUT -i {INTERFACE} -j ACCEPT; iptables -D FORWARD -i {INTERFACE} -j ACCEPT; iptables -D FORWARD -o {INTERFACE} -j ACCEPT; iptables -t nat -F POSTROUTING; iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
        lines = ["[Interface]", f"PrivateKey = {pk}", f"Address = {sip}", f"ListenPort = {port}", f"MTU = {DEFAULT_MTU}", f"PostUp = {POSTUP_SCRIPT}", f"PostDown = {post_down}", ""]
        with open(CONFIG_PATH, "w") as f: f.write("\n".join(lines))
        with open(SERVER_META_FILE, "w") as f: json.dump({"address": sip, "listen_port": int(port), "interface": "eth0", "mtu": int(DEFAULT_MTU), "dns": DEFAULT_DNS}, f)

def bring_up_interface():
    logger.info("Initializing network hardening and WireGuard interface...")
    apply_base_hardening()
    if not os.path.exists(f"/sys/class/net/{INTERFACE}"):
        logger.info(f"Interface {INTERFACE} is down. Bringing it up...")
        res = subprocess.run(["wg-quick", "up", CONFIG_PATH], capture_output=True, text=True)
        if res.returncode != 0: 
            logger.error(f"Startup Failed: {res.stderr}")
        else:
            logger.info(f"Interface {INTERFACE} brought up successfully.")
    else:
        logger.info(f"Interface {INTERFACE} is already up. Manually triggering restoration script...")
        subprocess.run([POSTUP_SCRIPT], shell=True)

    res = subprocess.run(f"ip addr show {INTERFACE}", shell=True, capture_output=True, text=True)
    if "inet " not in res.stdout:
        sub_str = os.getenv("WG_SUBNET", "10.8.0.0/24")
        sip = f"{ipaddress.ip_network(sub_str).network_address + 1}/24"
        subprocess.run(f"ip addr add {sip} dev {INTERFACE}", shell=True)
    sync_peer_rules()

# --- API Endpoints ---
@app.get("/health")
async def health_check():
    if not os.path.exists(f"/sys/class/net/{INTERFACE}"): raise HTTPException(status_code=503)
    return {"status": "healthy", "interface": INTERFACE}

@app.get("/status", response_model=Dict[str, PeerStats])
async def get_status(authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    try: dump = run_command(["wg", "show", INTERFACE, "dump"])
    except: dump = ""
    state = {}
    if os.path.exists(CLIENT_STATE_FILE):
        with open(CLIENT_STATE_FILE) as f: state = json.load(f)
    stats = {}
    for pk, s in state.items(): stats[pk] = PeerStats(enabled=s.get("enabled", True), nat_mode=s.get("mode", "off"), allowed_ips=s.get("allowed_ips", ""))
    for line in dump.splitlines():
        parts = line.split('\t')
        if len(parts) >= 8:
            pk = parts[0]
            if pk in stats: 
                rx_off = state[pk].get("rx_offset", 0)
                tx_off = state[pk].get("tx_offset", 0)
                
                raw_rx, raw_tx = int(parts[5]), int(parts[6])
                # If server rebooted, raw counters are smaller than offsets. Reset offsets.
                if raw_rx < rx_off or raw_tx < tx_off:
                    state[pk]["rx_offset"] = 0
                    state[pk]["tx_offset"] = 0
                    rx_off, tx_off = 0, 0
                    with open(CLIENT_STATE_FILE, "w") as f: json.dump(state, f, indent=2)

                stats[pk].last_handshake = int(parts[4])
                stats[pk].rx_bytes = max(0, raw_rx - rx_off)
                stats[pk].tx_bytes = max(0, raw_tx - tx_off)
    return stats

@app.get("/status/live", response_model=LiveStatusResponse)
async def get_live_status(authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    
    state = {}
    if os.path.exists(CLIENT_STATE_FILE):
        with open(CLIENT_STATE_FILE) as f: state = json.load(f)
        
    server_meta = {}
    if os.path.exists(SERVER_META_FILE):
        with open(SERVER_META_FILE) as f: server_meta = json.load(f)
        
    try: dump = run_command(["wg", "show", INTERFACE, "dump"])
    except: dump = ""
    
    try:
        with open(f"/sys/class/net/{INTERFACE}/statistics/rx_bytes") as f: s_rx = int(f.read().strip())
        with open(f"/sys/class/net/{INTERFACE}/statistics/tx_bytes") as f: s_tx = int(f.read().strip())
    except: s_rx, s_tx = 0, 0
    
    s_rx_off = server_meta.get("rx_offset", 0)
    s_tx_off = server_meta.get("tx_offset", 0)
    
    # If server rebooted, raw counters are smaller than offsets. Reset offsets.
    if s_rx < s_rx_off or s_tx < s_tx_off:
        server_meta["rx_offset"] = 0
        server_meta["tx_offset"] = 0
        s_rx_off, s_tx_off = 0, 0
        with open(SERVER_META_FILE, "w") as f: json.dump(server_meta, f, indent=2)
    
    ls = live_speeds.get("server", {"rx": 0, "tx": 0})
    srv_stats = ServerStats(
        rx_bytes=max(0, s_rx - s_rx_off), 
        tx_bytes=max(0, s_tx - s_tx_off),
        rx_speed=ls["rx"],
        tx_speed=ls["tx"]
    )
    
    peers = {}
    for pk, s in state.items(): 
        peers[pk] = PeerStats(
            enabled=s.get("enabled", True), 
            nat_mode=s.get("mode", "off"), 
            allowed_ips=s.get("allowed_ips", "")
        )
        
    for line in dump.splitlines():
        parts = line.split('\t')
        if len(parts) >= 8:
            pk = parts[0]
            if pk in peers:
                rx_off = state[pk].get("rx_offset", 0)
                tx_off = state[pk].get("tx_offset", 0)
                raw_rx, raw_tx = int(parts[5]), int(parts[6])
                
                if raw_rx < rx_off or raw_tx < tx_off:
                    state[pk]["rx_offset"] = 0
                    state[pk]["tx_offset"] = 0
                    rx_off, tx_off = 0, 0
                    with open(CLIENT_STATE_FILE, "w") as f: json.dump(state, f, indent=2)
                
                peers[pk].last_handshake = int(parts[4])
                peers[pk].rx_bytes = max(0, raw_rx - rx_off)
                peers[pk].tx_bytes = max(0, raw_tx - tx_off)
                
                pls = live_speeds.get(pk, {"rx": 0, "tx": 0})
                peers[pk].rx_speed = pls.get("rx", 0)
                peers[pk].tx_speed = pls.get("tx", 0)
                
    return LiveStatusResponse(server=srv_stats, peers=peers)

@app.post("/server/reset-counters")
async def reset_server_counters(authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        if os.path.exists(SERVER_META_FILE):
            with open(SERVER_META_FILE) as f: m = json.load(f)
            try:
                with open(f"/sys/class/net/{INTERFACE}/statistics/rx_bytes") as f: m["rx_offset"] = int(f.read().strip())
                with open(f"/sys/class/net/{INTERFACE}/statistics/tx_bytes") as f: m["tx_offset"] = int(f.read().strip())
            except: pass
            with open(SERVER_META_FILE, "w") as f: json.dump(m, f)
    return {"status": "reset"}

@app.post("/peer/{pubkey:path}/reset-counters")
async def reset_peer_counters(pubkey: str, authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        if not os.path.exists(CLIENT_STATE_FILE): raise HTTPException(status_code=404)
        with open(CLIENT_STATE_FILE) as f: state = json.load(f)
        if pubkey not in state: raise HTTPException(status_code=404)
        
        dump = run_command(["wg", "show", INTERFACE, "transfer"], check=False)
        if dump:
            for line in dump.splitlines():
                parts = line.split('\t')
                if len(parts) >= 3 and parts[0] == pubkey:
                    state[pubkey]["rx_offset"] = int(parts[1])
                    state[pubkey]["tx_offset"] = int(parts[2])
                    break
        with open(CLIENT_STATE_FILE, "w") as f: json.dump(state, f, indent=2)
    return {"status": "reset"}

@app.post("/server/init")
async def init_server(config: ServerConfig, authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        ensure_postup_script()
        with open(SERVER_META_FILE, "w") as f: json.dump(config.model_dump(), f)
        post_down = f"iptables -D INPUT -i {INTERFACE} -j ACCEPT; iptables -D FORWARD -i {INTERFACE} -j ACCEPT; iptables -D FORWARD -o {INTERFACE} -j ACCEPT; iptables -t nat -F POSTROUTING; iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
        lines = ["[Interface]", f"PrivateKey = {config.private_key}", f"Address = {config.address}", f"ListenPort = {config.listen_port}", f"MTU = {config.mtu}", f"PostUp = {POSTUP_SCRIPT}", f"PostDown = {post_down}", ""]
        with open(CONFIG_PATH, "w") as f: f.write("\n".join(lines))
        run_command(["wg-quick", "down", CONFIG_PATH], check=False)
        run_command(["wg-quick", "up", CONFIG_PATH])
    return {"status": "initialized"}

@app.post("/peer/add")
async def add_peer(peer: Peer, authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        state = {}
        if os.path.exists(CLIENT_STATE_FILE):
            with open(CLIENT_STATE_FILE) as f: state = json.load(f)
        
        # Conflict purge
        new_ip = peer.allowed_ips.split('/')[0]
        for epk, ecfg in list(state.items()):
            eip = ecfg.get('allowed_ips', '').split('/')[0]
            if eip == new_ip and epk != peer.pubkey:
                manage_nat_rule("remove", ecfg['allowed_ips'], ecfg['mode'], ecfg['targets'], ecfg.get('custom_interface'))
                run_command(["wg", "set", INTERFACE, "peer", epk, "remove"], check=False)
                del state[epk]

        if peer.pubkey in state:
            old = state[peer.pubkey]
            manage_nat_rule("remove", old['allowed_ips'], old['mode'], old['targets'], old.get('custom_interface'))
        
        if peer.enabled:
            cmd = ["wg", "set", INTERFACE, "peer", peer.pubkey, "allowed-ips", peer.allowed_ips]
            if peer.endpoint: cmd += ["endpoint", peer.endpoint]
            if peer.persistent_keepalive: cmd += ["persistent-keepalive", str(peer.persistent_keepalive)]
            run_command(cmd)
            
        state[peer.pubkey] = {"allowed_ips": peer.allowed_ips, "mode": peer.nat_mode, "targets": peer.split_targets, "enabled": peer.enabled, "dns": peer.dns or DEFAULT_DNS, "mtu": peer.mtu or int(DEFAULT_MTU), "persistent_keepalive": peer.persistent_keepalive, "custom_interface": peer.custom_interface}
        with open(CLIENT_STATE_FILE, "w") as f: json.dump(state, f, indent=2)
        if peer.enabled: manage_nat_rule("add", peer.allowed_ips, peer.nat_mode, peer.split_targets, peer.custom_interface)
    return {"status": "added", "ip": peer.allowed_ips}

@app.post("/peer/toggle")
async def toggle_peer(req: PeerToggle, authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        state = {}
        if os.path.exists(CLIENT_STATE_FILE):
             with open(CLIENT_STATE_FILE) as f: state = json.load(f)
             if req.pubkey in state:
                p = state[req.pubkey]
                if p.get("enabled", True) == req.enabled: return {"status": "unchanged"}
                p["enabled"] = req.enabled
                
                if req.enabled:
                    cmd = ["wg", "set", INTERFACE, "peer", req.pubkey, "allowed-ips", p["allowed_ips"]]
                    if p.get("persistent_keepalive"): cmd += ["persistent-keepalive", str(p["persistent_keepalive"])]
                    run_command(cmd)
                    manage_nat_rule("add", p['allowed_ips'], p['mode'], p['targets'], p.get('custom_interface'))
                else:
                    manage_nat_rule("remove", p['allowed_ips'], p['mode'], p['targets'], p.get('custom_interface'))
                    run_command(["wg", "set", INTERFACE, "peer", req.pubkey, "remove"], check=False)
                
                with open(CLIENT_STATE_FILE, "w") as f: json.dump(state, f, indent=2)
                return {"status": "toggled", "enabled": req.enabled}
        raise HTTPException(status_code=404, detail="Peer not found")

@app.post("/system/flush")
async def flush_system(req: FlushRequest, authorization: str = Header(None)):
    """Restarts the firewall/network stack and re-applies ALL peer rules from the database."""
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        state = {}
        if os.path.exists(CLIENT_STATE_FILE):
            with open(CLIENT_STATE_FILE) as f: state = json.load(f)
            # 1. Clear existing rules for all known peers
            for pk, p in state.items():
                manage_nat_rule("remove", p['allowed_ips'], p['mode'], p['targets'], p.get('custom_interface'))
        
        # 2. Clear peers from kernel
        run_command(["wg", "set", INTERFACE, "peer", "all", "remove"], check=False)
        
        if req.wipe_database:
            if os.path.exists(CLIENT_STATE_FILE): os.remove(CLIENT_STATE_FILE)
            apply_base_hardening()
            return {"status": "flushed", "mode": "factory-reset"}
        
        # 3. Reload Infrastructure
        apply_base_hardening()
        
        # 4. RE-ADD ALL PEERS AND NAT RULES (The "Restart" behavior)
        for pk, p in state.items():
            if not p.get("enabled", True): continue
            # Add to kernel
            run_command(["wg", "set", INTERFACE, "peer", pk, "allowed-ips", p['allowed_ips'], "persistent-keepalive", str(p.get('persistent_keepalive', 25))])
            # Add NAT
            manage_nat_rule("add", p['allowed_ips'], p['mode'], p['targets'], p.get('custom_interface'))
            
    return {"status": "flushed", "mode": "sync-reload", "peers_restored": len(state)}

@app.delete("/peer/remove")
async def remove_peer(pubkey: str, authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    async with wg_lock:
        if os.path.exists(CLIENT_STATE_FILE):
             with open(CLIENT_STATE_FILE) as f: state = json.load(f)
             if pubkey in state:
                p = state[pubkey]
                manage_nat_rule("remove", p['allowed_ips'], p['mode'], p['targets'], p.get('custom_interface'))
                del state[pubkey]
                with open(CLIENT_STATE_FILE, "w") as f: json.dump(state, f, indent=2)
        run_command(["wg", "set", INTERFACE, "peer", pubkey, "remove"], check=False)
    return {"status": "removed"}

@app.get("/peer/{pubkey:path}/config")
async def get_peer_config(pubkey: str, private_key: str = "<CLIENT_PRIVATE_KEY>", server_endpoint: str = None, authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    if not os.path.exists(CLIENT_STATE_FILE): raise HTTPException(status_code=404)
    with open(CLIENT_STATE_FILE) as f: state = json.load(f)
    if pubkey not in state: raise HTTPException(status_code=404)
    p = state[pubkey]
    port = DEFAULT_PORT
    if os.path.exists(SERVER_META_FILE):
        with open(SERVER_META_FILE) as f: m = json.load(f); port = m.get('listen_port', port)
    raw_endp = server_endpoint or os.getenv("WG_ENDPOINT", "YOUR_SERVER_IP")
    endp = f"{raw_endp}:{port}" if ":" not in raw_endp else raw_endp
    with open(PUBLIC_KEY_PATH) as f: spub = f.read().strip()
    config = f"[Interface]\nPrivateKey = {private_key}\nAddress = {p['allowed_ips']}\nDNS = {p.get('dns', DEFAULT_DNS)}\nMTU = {p.get('mtu', DEFAULT_MTU)}\n\n[Peer]\nPublicKey = {spub}\nEndpoint = {endp}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {p.get('persistent_keepalive', 25)}\n"
    return Response(content=config, media_type="text/plain")

@app.get("/peer/{pubkey:path}/qrcode")
async def get_peer_qrcode(pubkey: str, private_key: str = "<CLIENT_PRIVATE_KEY>", server_endpoint: str = None, authorization: str = Header(None)):
    resp = await get_peer_config(pubkey, private_key, server_endpoint, authorization)
    img = qrcode.make(resp.body.decode()); buf = io.BytesIO(); img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")

@app.post("/keys/generate", response_model=KeyResponse)
async def generate_keys(authorization: str = Header(None)):
    if authorization != f"Bearer {get_token()}": raise HTTPException(status_code=401)
    pr = run_command(["wg", "genkey"]); pu = run_command(["wg", "pubkey"], input_text=pr)
    return {"private_key": pr, "public_key": pu}

if __name__ == "__main__":
    import uvicorn
    os.makedirs(CONFIG_DIR, exist_ok=True)
    check_and_generate_identity()
    ensure_postup_script()
    check_and_generate_config()
    bring_up_interface()
    uvicorn.run(app, host="127.0.0.1", port=8000)
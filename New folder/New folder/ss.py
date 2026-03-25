# from sqlalchemy.orm import Session
# from entity.inventory_entity import CategoryEntity
# from sqlalchemy import create_engine
# from sqlalchemy.orm import sessionmaker

# # Replace with your actual database URL
# DATABASE_URL = "postgresql://postgres:admin123@localhost:5432/New_Saas"

# engine = create_engine(DATABASE_URL)
# SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# def verify_category_hierarchy(client_id: str, root_category_id: str):
#     db: Session = SessionLocal()
#     try:
#         # Fetch root category
#         root_cat = db.query(CategoryEntity).filter_by(client_id=client_id, id=root_category_id).first()
#         if not root_cat:
#             print(f"Category '{root_category_id}' not found.")
#             return

#         # Recursive function to print category tree
#         def print_category(cat, level=0):
#             indent = "  " * level
#             print(f"{indent}- {cat.id} ({cat.name})")
#             if cat.sub_categories:
#                 for sub_id in cat.sub_categories:
#                     sub_cat = db.query(CategoryEntity).filter_by(client_id=client_id, id=sub_id).first()
#                     if sub_cat:
#                         print_category(sub_cat, level + 1)
#                     else:
#                         print(f"{indent}  - {sub_id} (Not Found!)")
#         print(f"Hierarchy under '{root_category_id}':")
#         print_category(root_cat)
#     finally:
#         db.close()

# # Run the verification for your root category 'restaurant'
# verify_category_hierarchy('saas', 'restaurant')



import os
import socket
import logging
import time
import ctypes
import requests
import threading
import re
from datetime import datetime
from plyer import notification
from scapy.all import sniff, DNSQR, IP, TCP, Raw

# ----------------- Config -----------------
VT_API_KEY = "36d6f22e1c9ef3f3c060682d86006d94ae0d4f66cbe2697de49722cd50846af0"  
ALERT_COOLDOWN = 60  # seconds
MAX_ALERTS_PER_DOMAIN = 2
MALICIOUS_LIST_PATH = "malicious_websites.txt"
LOG_PATH = "listener_log.txt"
PORT = 9999
BUFFER_SIZE = 1024

# ----------------- Setup -----------------
logging.basicConfig(filename=LOG_PATH, level=logging.INFO, format="%(asctime)s - %(message)s")
print(" listener system activated")

def get_local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception as e:
        logging.error(f"Failed to get local IP: {e}")
        return None

MAIN_SYSTEM_IP = get_local_ip()
def detect_main_system_ip():
    try:
        local_ip = get_local_ip()
        subnet = ".".join(local_ip.split(".")[:3])
        for i in range(1, 255):
            ip = f"{subnet}.{i}"
            if ip == local_ip:
                continue
            for port in range(8501, 8511):
                try:
                    sock = socket.create_connection((ip, port), timeout=0.5)
                    sock.close()
                    print(f" Main system detected at: {ip}:{port}")
                    return ip
                except:
                    continue
        print("Main system not found.")
        return None
    except Exception as e:
        logging.error(f"Main system IP detection failed: {e}")
        return None

# MAIN_SYSTEM_IP = detect_main_system_ip()
MAIN_SYSTEM_IP = None
def resolve_main_ip():
    global MAIN_SYSTEM_IP
    MAIN_SYSTEM_IP = detect_main_system_ip()

threading.Thread(target=resolve_main_ip, daemon=True).start()

# ----------------- Domain List -----------------
FORCE_ALERT_DOMAINS = set()
if os.path.exists(MALICIOUS_LIST_PATH):
    with open(MALICIOUS_LIST_PATH, "r") as f:
        FORCE_ALERT_DOMAINS = set(line.strip().lower() for line in f if line.strip())

# ----------------- Notification -----------------
def show_popup(title, message):
    try:
        notification.notify(title=title, message=message, timeout=10)
        print(f" Notification triggered: {title} → {message}")
        time.sleep(2)
    except Exception:
        try:
            ctypes.windll.user32.MessageBoxW(0, message, title, 1)
        except Exception as fallback_error:
            logging.error(f"Fallback popup failed: {fallback_error}")

# ----------------- Reputation Check -----------------
domain_cache = {}

def is_domain_malicious(domain):
    if not VT_API_KEY:
        return "unknown"
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            if stats.get("malicious", 0) > 0:
                return "malicious"
            elif stats.get("suspicious", 0) > 0:
                return "suspicious"
            else:
                return "clean"
        return "unknown"
    except Exception as e:
        logging.error(f"VT Error: {e}")
        return "error"

def is_domain_malicious_cached(domain):
    domain = domain.lower().strip()
    if domain in domain_cache:
        return domain_cache[domain]
    verdict = is_domain_malicious(domain)
    domain_cache[domain] = verdict
    return verdict

# ----------------- Alert Logic -----------------
last_alert = {}
alert_count = {}

def should_alert(domain, ip):
    key = f"{domain}_{ip}"
    now = time.time()
    if key not in last_alert or now - last_alert[key] > ALERT_COOLDOWN:
        last_alert[key] = now
        alert_count[key] = 1
        return True
    if alert_count.get(key, 0) < MAX_ALERTS_PER_DOMAIN:
        alert_count[key] += 1
        return True
    return False

def send_alert_to(ip, message):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(message.encode("utf-8"), (ip, PORT))
        print(f" Alert sent to {ip}: {message}")
    except Exception as e:
        logging.error(f"Send error: {e}")

# ----------------- Passive Domain Monitor -----------------
def passive_domain_monitor():
    print(" Passive domain monitor started...")

    def process_packet(packet):
        try:
            src_ip = packet[IP].src if packet.haslayer(IP) else "Unknown"
            domains = []

            if packet.haslayer(DNSQR):
                domains.append(packet[DNSQR].qname.decode().strip(".").lower())
            elif packet.haslayer(Raw) and packet.haslayer(TCP):
                payload = packet[Raw].load.decode(errors="ignore").lower()
                lines = [line for line in payload.splitlines() if "host:" in line or "referer:" in line]
                found = re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", " ".join(lines))
                domains.extend(found)

            for domain in domains:
                verdict = "malicious" if domain in FORCE_ALERT_DOMAINS else is_domain_malicious_cached(domain)
                if verdict in ["malicious", "suspicious"] and should_alert(domain, src_ip):
                    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    alert = f" {timestamp} → Device accessed {verdict} domain: {domain}"
                    show_popup(" Malicious Website Access", alert)
                    local_ip = get_local_ip()
                    if MAIN_SYSTEM_IP and MAIN_SYSTEM_IP != local_ip:
                        send_alert_to(MAIN_SYSTEM_IP, alert)
                    if src_ip != local_ip:
                        send_alert_to(src_ip, alert)    
                        
                    logging.warning(alert)

        except Exception as e:
            logging.error(f"Sniff error: {e}")

    sniff(filter="udp port 53 or tcp port 80 or tcp port 443", prn=process_packet, store=0)

# ----------------- Listen for Main System Alerts -----------------
def listen_for_alerts():
    print(f" Listening for alerts on port {PORT}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("", PORT))
        print(f" Bound to port {PORT}. Waiting for alerts...")
    except Exception as e:
        logging.error(f"Bind error: {e}")
        return

    while True:
        try:
            data, addr = sock.recvfrom(BUFFER_SIZE)
            message = data.decode("utf-8", errors="replace")
            print(f" Alert received from {addr[0]}: {message}")
            logging.info(f"Alert from {addr[0]}: {message}")
            show_popup(" Network Alert", message)
        except Exception as e:
            logging.error(f"Receive error: {e}")


def detect_main_system_ip():
    try:
        local_ip = get_local_ip()
        subnet = ".".join(local_ip.split(".")[:3])
        for i in range(1, 255):
            ip = f"{subnet}.{i}"
            if ip == local_ip:
                continue
            try:
                url = f"http://{ip}:8501/dashboard-alive"
                response = requests.get(url, timeout=0.5)
                if response.status_code == 200:
                    print(f" Dashboard system detected at: {ip}")
                    return ip
            except:
                continue
        print("Dashboard system not found.")
        return None
    except Exception as e:
        logging.error(f"Dashboard IP detection failed: {e}")
        return None

# ----------------- Main -----------------
if __name__ == "__main__":
    print("Starting listener thread...")
    threading.Thread(target=listen_for_alerts, daemon=True).start()
    print("Starting domain monitor thread...")
    threading.Thread(target=passive_domain_monitor, daemon=True).start()
    print(" Listener and domain monitor running in parallel...")
    while True:
        time.sleep(1)

import nmap
import subprocess
import socket
import ipaddress
import time

# -------------------------------
# CONFIGURATION
# -------------------------------
SUSPICIOUS_PORTS = [21, 23, 445]

# -------------------------------
# GET ACTIVE IP
# -------------------------------
def get_active_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # Detect active network
        ip = s.getsockname()[0]
    finally:
        s.close()
    return ip

# -------------------------------
# GET NETWORK RANGE
# -------------------------------
def get_network():
    ip = get_active_ip()
    network = ipaddress.ip_network(ip + "/24", strict=False)
    return str(network)

# -------------------------------
# SCAN NETWORK
# -------------------------------
def scan_network(network):
    print("\n[+] Scanning Network:", network)

    nm = nmap.PortScanner()
    nm.scan(hosts=network, arguments='-sn')

    hosts = []
    for host in nm.all_hosts():
        print("[+] Active Host:", host)
        hosts.append(host)

    return hosts

# -------------------------------
# SCAN PORTS
# -------------------------------
def scan_ports(ip):
    print(f"\n[+] Scanning {ip}")

    nm = nmap.PortScanner()
    nm.scan(ip, arguments='-p 1-1024')

    for proto in nm[ip].all_protocols():
        for port in nm[ip][proto]:
            if port in SUSPICIOUS_PORTS:
                print(f"[!] Suspicious Port {port} OPEN on {ip}")
                return True

    print("[-] No suspicious ports found")
    return False

# -------------------------------
# BLOCK IP (WINDOWS FIREWALL)
# -------------------------------
def block_ip(ip):
    print(f"[!] Blocking IP: {ip}")
    try:
        cmd = f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}'
        subprocess.run(cmd, shell=True)
        print(f"[+] {ip} blocked successfully")
    except Exception as e:
        print("Error:", e)

# -------------------------------
# MAIN FUNCTION
# -------------------------------
def main():
    while True:
        print("\n========== AUTO ADVANCED FIREWALL ==========")

        # Detect network automatically
        network = get_network()
        print("[+] Detected Network:", network)

        # Scan network
        hosts = scan_network(network)

        # Scan each host
        for ip in hosts:
            if scan_ports(ip):
                block_ip(ip)

        print("\n[+] Waiting for next scan...\n")
        time.sleep(50)   # delay (you set 50 sec)

# -------------------------------
# RUN PROGRAM (IMPORTANT FIX)
# -------------------------------
if __name__ == "__main__":
    main() 
"""
NetScan Security Platform - Backend
====================================
Libraries Used:
  - flask            : Web framework, REST API, SSE streaming
  - flask-cors       : Cross-Origin Resource Sharing for frontend
  - scapy            : Raw packet crafting, ARP scanning, DoS detection
  - psutil           : Network interface stats, connection enumeration
  - netifaces        : Physical NIC details, MAC addresses, gateway info
  - nmap (python-nmap): Port scanning, OS fingerprinting, service detection
  - dnspython        : DNS resolution and reverse lookups
  - requests         : HTTP probe for service fingerprinting
  - socket           : Built-in TCP connect scanning and hostname resolution
  - threading        : Concurrent scanning without blocking
  - collections      : Traffic counters for DoS anomaly detection
"""

import json
import socket
import threading
import time
import subprocess
from collections import defaultdict, deque
from datetime import datetime

from flask import Flask, jsonify, request, Response, stream_with_context, send_from_directory
from flask_cors import CORS

# ── Optional imports (graceful fallback if not installed) ──────────────────────
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    import netifaces
    HAS_NETIFACES = True
except ImportError:
    HAS_NETIFACES = False

try:
    import nmap
    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

try:
    import dns.resolver
    import dns.reversename
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    from scapy.all import ARP, Ether, srp, IP, TCP, sniff, conf
    HAS_SCAPY = True
    conf.verb = 0  # suppress scapy output
except ImportError:
    HAS_SCAPY = False

# ── Flask App Setup ────────────────────────────────────────────────────────────
app = Flask(__name__, static_folder='.', static_url_path='')
CORS(app)

# ── Global state for DoS / traffic monitoring ──────────────────────────────────
traffic_monitor = {
    "packet_counts": defaultdict(lambda: deque(maxlen=60)),  # per-IP ring buffer
    "connection_counts": defaultdict(int),
    "alerts": [],
    "monitoring": False,
    "thread": None,
}

DOS_THRESHOLD_PPS = 500      # packets/sec from single IP → alert
SYN_FLOOD_THRESHOLD = 200    # SYN packets/sec from single IP → SYN flood


# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 1 — Physical Connections
# ═══════════════════════════════════════════════════════════════════════════════

def scan_physical_connections():
    """
    Enumerate all network interfaces with link status, speed, MAC address,
    duplex mode, and MTU. Uses psutil + netifaces.
    """
    results = []

    if HAS_PSUTIL:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()

        for iface, st in stats.items():
            entry = {
                "interface": iface,
                "is_up": st.isup,
                "speed_mbps": st.speed if st.speed > 0 else None,
                "duplex": _duplex_label(st.duplex),
                "mtu": st.mtu,
                "mac": None,
                "ipv4": [],
                "ipv6": [],
            }

            # MAC address via netifaces (more reliable) or psutil fallback
            if HAS_NETIFACES and iface in netifaces.interfaces():
                nl = netifaces.ifaddresses(iface)
                if netifaces.AF_LINK in nl:
                    entry["mac"] = nl[netifaces.AF_LINK][0].get("addr", "N/A")
            elif iface in addrs:
                for a in addrs[iface]:
                    if a.family == psutil.AF_LINK if hasattr(psutil, "AF_LINK") else -1:
                        entry["mac"] = a.address

            # IP addresses
            if iface in addrs:
                for a in addrs[iface]:
                    if a.family == socket.AF_INET:
                        entry["ipv4"].append({
                            "address": a.address,
                            "netmask": a.netmask,
                            "broadcast": a.broadcast,
                        })
                    elif a.family == socket.AF_INET6:
                        entry["ipv6"].append({"address": a.address})

            results.append(entry)
    else:
        # Fallback: parse 'ip link' on Linux
        try:
            out = subprocess.check_output(["ip", "link"], text=True)
            results.append({"raw": out, "error": "psutil not available"})
        except Exception:
            results.append({"error": "psutil not installed and 'ip link' failed"})

    return results


def _duplex_label(d):
    try:
        from psutil._common import NicDuplex
        return {
            NicDuplex.NIC_DUPLEX_FULL: "Full",
            NicDuplex.NIC_DUPLEX_HALF: "Half",
            NicDuplex.NIC_DUPLEX_UNKNOWN: "Unknown",
        }.get(d, "Unknown")
    except Exception:
        return "Unknown"


# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 2 — Connection to Router / Gateway
# ═══════════════════════════════════════════════════════════════════════════════

def scan_router_connection():
    """
    Detect default gateway, measure latency with ICMP ping,
    ARP-scan the local subnet to discover live hosts,
    and attempt to identify the router manufacturer from MAC OUI.
    """
    result = {
        "gateway_ip": None,
        "gateway_mac": None,
        "gateway_manufacturer": None,
        "gateway_latency_ms": None,
        "local_subnet": None,
        "arp_hosts": [],
    }

    # ── Default gateway ────────────────────────────────────────────────────────
    if HAS_NETIFACES:
        gws = netifaces.gateways()
        default_gw = gws.get("default", {}).get(netifaces.AF_INET)
        if default_gw:
            result["gateway_ip"] = default_gw[0]
            result["local_subnet"] = _get_subnet_for_iface(default_gw[1])
    else:
        result["gateway_ip"] = _fallback_gateway()

    # ── Ping gateway ───────────────────────────────────────────────────────────
    if result["gateway_ip"]:
        result["gateway_latency_ms"] = _ping_ms(result["gateway_ip"])

    # ── ARP scan via scapy ─────────────────────────────────────────────────────
    if HAS_SCAPY and result["local_subnet"]:
        try:
            arp_req = ARP(pdst=result["local_subnet"])
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            answered, _ = srp(broadcast / arp_req, timeout=3, verbose=False)
            for sent, rcvd in answered:
                host = {
                    "ip": rcvd.psrc,
                    "mac": rcvd.hwsrc,
                    "manufacturer": _oui_lookup(rcvd.hwsrc),
                    "hostname": _reverse_dns(rcvd.psrc),
                }
                if rcvd.psrc == result["gateway_ip"]:
                    result["gateway_mac"] = rcvd.hwsrc
                    result["gateway_manufacturer"] = host["manufacturer"]
                result["arp_hosts"].append(host)
        except Exception as e:
            result["arp_error"] = str(e)
    elif result["gateway_ip"]:
        # Lightweight fallback: just resolve gateway hostname
        result["arp_hosts"].append({
            "ip": result["gateway_ip"],
            "mac": "ARP unavailable (need scapy)",
            "hostname": _reverse_dns(result["gateway_ip"]),
        })

    return result


def _get_subnet_for_iface(iface):
    """Return CIDR subnet string for a given interface, e.g. '192.168.1.0/24'."""
    try:
        if HAS_NETIFACES:
            addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET, [])
            if addrs:
                import ipaddress
                ip = addrs[0]["addr"]
                mask = addrs[0]["netmask"]
                net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                return str(net)
    except Exception:
        pass
    return None


def _fallback_gateway():
    """Parse /proc/net/route to find default gateway (Linux only)."""
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if parts[1] == "00000000":
                    gw_hex = parts[2]
                    gw = socket.inet_ntoa(bytes.fromhex(gw_hex)[::-1])
                    return gw
    except Exception:
        pass
    return "Unknown"


def _ping_ms(host):
    """Run system ping and extract average RTT in ms."""
    import platform
    try:
        if platform.system().lower() == "windows":
            out = subprocess.check_output(
                ["ping", "-n", "3", host],
                stderr=subprocess.DEVNULL, text=True
            )
            # Windows: "Average = 5ms"
            for line in out.splitlines():
                if "Average" in line or "average" in line:
                    parts = line.split("=")
                    if len(parts) >= 2:
                        ms_str = parts[-1].strip().replace("ms", "").strip()
                        return round(float(ms_str), 2)
        else:
            out = subprocess.check_output(
                ["ping", "-c", "3", "-W", "2", host],
                stderr=subprocess.DEVNULL, text=True
            )
            for line in out.splitlines():
                if "avg" in line or "average" in line:
                    parts = line.split("/")
                    if len(parts) >= 5:
                        return round(float(parts[4]), 2)
    except Exception:
        pass
    return None


def _oui_lookup(mac):
    """
    Minimal OUI (first 3 octets) lookup against a small known-vendor table.
    For production, replace with a full IEEE OUI database or an online API.
    """
    oui_table = {
        "00:50:56": "VMware", "08:00:27": "VirtualBox", "00:0c:29": "VMware",
        "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
        "00:1a:2b": "Cisco", "00:1b:67": "Cisco", "00:1c:0e": "Cisco",
        "e8:9f:80": "TP-Link", "50:c7:bf": "TP-Link", "a0:f3:c1": "TP-Link",
        "c8:d3:ff": "ASUS", "04:d4:c4": "ASUS", "f0:2f:74": "ASUS",
        "00:26:b9": "Dell", "f4:8e:38": "Dell", "18:66:da": "Dell",
        "3c:52:82": "Apple", "a4:83:e7": "Apple", "00:03:93": "Apple",
        "00:1a:11": "Google", "54:60:09": "Google", "f4:f5:d8": "Google",
        "00:50:ba": "D-Link", "1c:7e:e5": "D-Link", "00:19:5b": "D-Link",
        "00:18:e7": "Netgear", "20:4e:7f": "Netgear", "c0:3f:0e": "Netgear",
    }
    prefix = mac[:8].lower()
    return oui_table.get(prefix, "Unknown Manufacturer")


def _reverse_dns(ip):
    """Reverse DNS lookup with a 2-second timeout."""
    if HAS_DNS:
        try:
            rev = dns.reversename.from_address(ip)
            ans = dns.resolver.resolve(rev, "PTR", lifetime=2)
            return str(ans[0]).rstrip(".")
        except Exception:
            pass
    else:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
    return None


# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 3 — IP Addresses
# ═══════════════════════════════════════════════════════════════════════════════

def scan_ip_addresses(target_range=None):
    """
    Enumerate all active IPs on the network.
    For each host: open ports (via nmap), OS fingerprint, services, hostname.
    Falls back to socket-based TCP connect scan if nmap is unavailable.
    """
    results = []
    hosts_to_scan = []

    # Collect from ARP scan results (already have live hosts)
    router_data = scan_router_connection()
    hosts_to_scan = [h["ip"] for h in router_data.get("arp_hosts", [])]

    # If no ARP results, add gateway + self
    if not hosts_to_scan:
        if router_data.get("gateway_ip"):
            hosts_to_scan.append(router_data["gateway_ip"])
        hosts_to_scan.append(_get_own_ip())

    for ip in hosts_to_scan:
        host_info = {
            "ip": ip,
            "hostname": _reverse_dns(ip),
            "open_ports": [],
            "os_guess": None,
            "services": [],
            "is_up": True,
        }

        if HAS_NMAP:
            host_info.update(_nmap_scan(ip))
        else:
            host_info["open_ports"] = _tcp_connect_scan(ip, COMMON_PORTS)

        results.append(host_info)

    return results


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                3306, 3389, 5900, 8080, 8443, 8888, 27017]


def _nmap_scan(ip):
    """
    Use python-nmap to run: service version detection + OS fingerprinting.
    Requires nmap binary installed on the system.
    """
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=ip, arguments="-sV -O --osscan-guess -T4 --top-ports 100",
                timeout=30)
    except Exception as e:
        return {"nmap_error": str(e)}

    if ip not in nm.all_hosts():
        return {"is_up": False}

    data = nm[ip]
    open_ports = []
    services = []

    for proto in data.all_protocols():
        for port, pdata in data[proto].items():
            if pdata["state"] == "open":
                svc = {
                    "port": port,
                    "protocol": proto,
                    "service": pdata.get("name", ""),
                    "product": pdata.get("product", ""),
                    "version": pdata.get("version", ""),
                }
                open_ports.append(port)
                services.append(svc)

    os_guess = None
    osmatch = data.get("osmatch", [])
    if osmatch:
        top = osmatch[0]
        os_guess = f"{top.get('name', 'Unknown')} ({top.get('accuracy', '?')}%)"

    return {
        "open_ports": open_ports,
        "services": services,
        "os_guess": os_guess,
    }


def _tcp_connect_scan(ip, ports):
    """Pure-Python fallback: TCP connect scan on common ports."""
    open_ports = []

    def check(port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex((ip, port)) == 0:
                open_ports.append(port)
            s.close()
        except Exception:
            pass

    threads = [threading.Thread(target=check, args=(p,)) for p in ports]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=2)
    return sorted(open_ports)


def _get_own_ip():
    """Get this machine's primary outbound IP."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ═══════════════════════════════════════════════════════════════════════════════
# STAGE 4 — DNS Analysis
# ═══════════════════════════════════════════════════════════════════════════════

def scan_dns(domains=None):
    """
    Resolve multiple record types for given domains.
    Also checks for DNS leak (compares system resolver vs 8.8.8.8).
    """
    if not domains:
        domains = _auto_discover_domains()

    results = []

    for domain in domains:
        entry = {
            "domain": domain,
            "records": {},
            "dnssec": False,
            "ttls": {},
        }

        if HAS_DNS:
            for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]:
                try:
                    answers = dns.resolver.resolve(domain, rtype, lifetime=3)
                    entry["records"][rtype] = [str(r) for r in answers]
                    entry["ttls"][rtype] = answers.rrset.ttl
                except Exception:
                    pass

            # DNSSEC check
            try:
                dns.resolver.resolve(domain, "DNSKEY", lifetime=3)
                entry["dnssec"] = True
            except Exception:
                entry["dnssec"] = False
        else:
            try:
                ips = socket.getaddrinfo(domain, None)
                entry["records"]["A"] = list({r[4][0] for r in ips
                                              if "." in r[4][0]})
            except Exception:
                pass

        results.append(entry)

    # DNS leak detection
    leak_result = _check_dns_leak()
    return {"domains": results, "dns_leak": leak_result}


def _auto_discover_domains():
    """Guess relevant local domains from gateway hostname and system hostname."""
    domains = []
    try:
        hostname = socket.gethostname()
        fqdn = socket.getfqdn()
        domains.append(hostname)
        if fqdn != hostname:
            domains.append(fqdn)
        # Add common test domains
        domains.extend(["google.com", "cloudflare.com"])
    except Exception:
        domains = ["google.com", "cloudflare.com"]
    return list(dict.fromkeys(domains))  # deduplicate, preserve order


def _check_dns_leak():
    """
    Basic DNS leak check: resolve a domain using the system resolver
    and compare the answering server to known public resolvers.
    """
    known_public = {
        "8.8.8.8": "Google DNS",
        "8.8.4.4": "Google DNS",
        "1.1.1.1": "Cloudflare",
        "1.0.0.1": "Cloudflare",
        "9.9.9.9": "Quad9",
        "208.67.222.222": "OpenDNS",
    }
    if not HAS_DNS:
        return {"status": "dnspython not installed"}

    try:
        resolver = dns.resolver.Resolver()
        nameservers = resolver.nameservers
        leak_status = []
        for ns in nameservers:
            tag = known_public.get(ns, "Private/ISP resolver")
            leak_status.append({"nameserver": ns, "type": tag})
        return {
            "nameservers": leak_status,
            "potentially_leaking": all(
                "Private" in s["type"] or "ISP" in s["type"]
                for s in leak_status
            ),
        }
    except Exception as e:
        return {"error": str(e)}


# ═══════════════════════════════════════════════════════════════════════════════
# SECURITY — DoS Detection & Vulnerability Analysis
# ═══════════════════════════════════════════════════════════════════════════════

def analyze_vulnerabilities(host_data):
    """
    Rule-based vulnerability analysis on discovered open ports and services.
    Checks for: unencrypted services, default credentials exposure,
    insecure protocols, unnecessary attack surface.
    """
    vulns = []

    RISKY_PORTS = {
        21:    ("FTP — plaintext credentials", "HIGH"),
        23:    ("Telnet — plaintext protocol, deprecated", "CRITICAL"),
        25:    ("SMTP open relay risk", "MEDIUM"),
        110:   ("POP3 — plaintext email retrieval", "MEDIUM"),
        143:   ("IMAP — plaintext email retrieval", "MEDIUM"),
        445:   ("SMB — EternalBlue / ransomware vector", "HIGH"),
        3389:  ("RDP exposed — brute-force target", "HIGH"),
        5900:  ("VNC exposed — remote access without VPN", "HIGH"),
        27017: ("MongoDB — often runs without auth by default", "CRITICAL"),
        6379:  ("Redis — often runs without auth by default", "CRITICAL"),
        9200:  ("Elasticsearch — data exposure risk", "HIGH"),
        11211: ("Memcached — amplification DDoS vector", "HIGH"),
    }

    for host in host_data:
        host_vulns = []
        for port in host.get("open_ports", []):
            if port in RISKY_PORTS:
                desc, severity = RISKY_PORTS[port]
                host_vulns.append({
                    "port": port,
                    "description": desc,
                    "severity": severity,
                    "recommendation": _remediation(port),
                })
        if host_vulns:
            vulns.append({
                "host": host["ip"],
                "hostname": host.get("hostname"),
                "vulnerabilities": host_vulns,
            })

    return vulns


def _remediation(port):
    recs = {
        21:    "Disable FTP; use SFTP (port 22) instead.",
        23:    "Disable Telnet immediately; use SSH.",
        25:    "Restrict SMTP relay; use authenticated submission on port 587.",
        110:   "Migrate to POP3S (port 995) or switch to IMAPS.",
        143:   "Migrate to IMAPS (port 993).",
        445:   "Disable SMBv1; block at firewall if not needed internally.",
        3389:  "Restrict RDP to VPN only; enable Network Level Authentication.",
        5900:  "Disable VNC or restrict to VPN tunnel only.",
        27017: "Enable MongoDB authentication; bind to localhost only.",
        6379:  "Enable Redis authentication; bind to localhost only.",
        9200:  "Enable Elasticsearch security; restrict with firewall.",
        11211: "Bind Memcached to localhost; block UDP port 11211 at firewall.",
    }
    return recs.get(port, "Review if this port needs to be publicly accessible.")


def start_traffic_monitor(interface=None):
    """
    Start a background scapy sniffer to count packets per source IP
    and detect DoS / SYN flood patterns.
    Requires root/administrator privileges for raw socket access.
    """
    if not HAS_SCAPY:
        return {"error": "scapy not installed — cannot monitor traffic"}
    if traffic_monitor["monitoring"]:
        return {"status": "already running"}

    traffic_monitor["monitoring"] = True
    traffic_monitor["alerts"] = []

    def packet_callback(pkt):
        if IP in pkt:
            src = pkt[IP].src
            now = time.time()
            buf = traffic_monitor["packet_counts"][src]
            buf.append(now)
            # Count packets in the last second
            recent = [t for t in buf if now - t <= 1.0]
            pps = len(recent)
            if pps > DOS_THRESHOLD_PPS:
                _add_alert("DoS", src, f"{pps} pkt/s exceeds threshold ({DOS_THRESHOLD_PPS})")
            if TCP in pkt and pkt[TCP].flags == 0x02:  # SYN flag
                traffic_monitor["connection_counts"][src] += 1
                if traffic_monitor["connection_counts"][src] > SYN_FLOOD_THRESHOLD:
                    _add_alert("SYN Flood", src,
                               f"{traffic_monitor['connection_counts'][src]} SYN packets")

    def sniffer():
        try:
            sniff(prn=packet_callback, store=False,
                  stop_filter=lambda _: not traffic_monitor["monitoring"],
                  iface=interface)
        except Exception as e:
            traffic_monitor["monitoring"] = False
            _add_alert("ERROR", "sniffer", str(e))

    t = threading.Thread(target=sniffer, daemon=True)
    traffic_monitor["thread"] = t
    t.start()
    return {"status": "started"}


def stop_traffic_monitor():
    traffic_monitor["monitoring"] = False
    traffic_monitor["connection_counts"].clear()
    return {"status": "stopped"}


def _add_alert(alert_type, src_ip, detail):
    alert = {
        "type": alert_type,
        "source_ip": src_ip,
        "detail": detail,
        "timestamp": datetime.now().isoformat(),
    }
    traffic_monitor["alerts"].append(alert)
    # Keep only the last 100 alerts
    if len(traffic_monitor["alerts"]) > 100:
        traffic_monitor["alerts"] = traffic_monitor["alerts"][-100:]


# ═══════════════════════════════════════════════════════════════════════════════
# Flask Routes
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/status")
def status():
    return jsonify({
        "status": "online",
        "capabilities": {
            "psutil": HAS_PSUTIL,
            "netifaces": HAS_NETIFACES,
            "nmap": HAS_NMAP,
            "scapy": HAS_SCAPY,
            "dnspython": HAS_DNS,
        },
        "timestamp": datetime.now().isoformat(),
    })


@app.route("/api/scan/physical")
def api_physical():
    """Stage 1: Physical interface enumeration."""
    try:
        data = scan_physical_connections()
        return jsonify({"success": True, "data": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan/router")
def api_router():
    """Stage 2: Router / gateway discovery and ARP scan."""
    try:
        data = scan_router_connection()
        return jsonify({"success": True, "data": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan/ip")
def api_ip():
    """Stage 3: IP enumeration, port scan, OS fingerprint."""
    try:
        data = scan_ip_addresses()
        return jsonify({"success": True, "data": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan/dns")
def api_dns():
    """Stage 4: DNS record resolution and leak detection."""
    domains = request.args.get("domains", "").split(",")
    domains = [d.strip() for d in domains if d.strip()] or None
    try:
        data = scan_dns(domains)
        return jsonify({"success": True, "data": data})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan/full")
def api_full_scan():
    """
    Full pipeline scan via Server-Sent Events (SSE).
    The frontend receives each stage result as it completes.
    """
    def generate():
        def emit(stage, payload):
            return f"data: {json.dumps({'stage': stage, 'payload': payload})}\n\n"

        yield emit("status", {"message": "Starting physical scan..."})
        try:
            phys = scan_physical_connections()
            yield emit("physical", phys)
        except Exception as e:
            yield emit("physical_error", {"error": str(e)})

        yield emit("status", {"message": "Scanning router & ARP table..."})
        try:
            router = scan_router_connection()
            yield emit("router", router)
        except Exception as e:
            yield emit("router_error", {"error": str(e)})

        yield emit("status", {"message": "Scanning IP addresses & ports..."})
        try:
            ip_data = scan_ip_addresses()
            yield emit("ip", ip_data)
            # Inline vulnerability analysis
            vulns = analyze_vulnerabilities(ip_data)
            yield emit("vulnerabilities", vulns)
        except Exception as e:
            yield emit("ip_error", {"error": str(e)})

        yield emit("status", {"message": "Running DNS analysis..."})
        try:
            dns_data = scan_dns()
            yield emit("dns", dns_data)
        except Exception as e:
            yield emit("dns_error", {"error": str(e)})

        yield emit("complete", {"message": "Scan complete."})

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.route("/api/security/vulnerabilities", methods=["POST"])
def api_vulns():
    """Analyse a JSON list of hosts for vulnerabilities."""
    host_data = request.json or []
    vulns = analyze_vulnerabilities(host_data)
    return jsonify({"success": True, "data": vulns})


@app.route("/api/security/monitor/start", methods=["POST"])
def api_monitor_start():
    iface = request.json.get("interface") if request.json else None
    result = start_traffic_monitor(iface)
    return jsonify(result)


@app.route("/api/security/monitor/stop", methods=["POST"])
def api_monitor_stop():
    return jsonify(stop_traffic_monitor())


@app.route("/api/security/alerts")
def api_alerts():
    return jsonify({
        "monitoring": traffic_monitor["monitoring"],
        "alerts": traffic_monitor["alerts"],
    })


@app.route("/api/security/alerts/stream")
def api_alerts_stream():
    """SSE stream for real-time DoS alerts."""
    def generate():
        sent = 0
        while True:
            alerts = traffic_monitor["alerts"]
            if len(alerts) > sent:
                for alert in alerts[sent:]:
                    yield f"data: {json.dumps(alert)}\n\n"
                sent = len(alerts)
            time.sleep(1)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Serve frontend ─────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory(".", "index.html")


if __name__ == "__main__":
    print("""
+----------------------------------------------+
|   NetScan Security Platform -- Backend       |
|   http://localhost:5000                      |
|                                              |
|   Run with admin for full scanning power     |
+----------------------------------------------+
    """)
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)

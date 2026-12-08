import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

COMMON_PORTS = {
    21: ("FTP", "High", "Unencrypted file transfer protocol exposed."),
    22: ("SSH", "Info", "SSH remote administration port is open."),
    23: ("Telnet", "High", "Insecure, unencrypted remote login protocol exposed."),
    80: ("HTTP", "Info", "Standard unencrypted web port open."),
    443: ("HTTPS", "Info", "Standard encrypted web port open."),
    3306: ("MySQL", "High", "Database port exposed directly to the internet."),
    8080: ("HTTP-Alt", "Low", "Alternative web/proxy port open.")
}

def scan_ports(url):
    findings = []
    hostname = urlparse(url).hostname
    if not hostname:
        return findings

    for port, (service, severity, desc) in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        result = sock.connect_ex((hostname, port))
        sock.close()
        if result == 0:
            findings.append({
                "category": "Network Exposure",
                "title": f"Open Port {port} ({service})",
                "severity": severity,
                "url": f"{hostname}:{port}",
                "description": desc
            })
    return findings

def check_ssl_certificate(url):
    findings = []
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return findings

    hostname = parsed.hostname
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert["notAfter"]
                expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry_date - datetime.utcnow()).days

                if days_left < 0:
                    findings.append({
                        "category": "Cryptography",
                        "title": "Expired SSL/TLS Certificate",
                        "severity": "High",
                        "url": url,
                        "description": f"Certificate expired {abs(days_left)} days ago."
                    })
                elif days_left < 30:
                    findings.append({
                        "category": "Cryptography",
                        "title": "SSL/TLS Certificate Expiring Soon",
                        "severity": "Medium",
                        "url": url,
                        "description": f"Certificate expires in {days_left} days ({expiry_date.date()})."
                    })
    except Exception as e:
        findings.append({
            "category": "Cryptography",
            "title": "SSL/TLS Handshake Failed",
            "severity": "High",
            "url": url,
            "description": f"Could not verify SSL certificate: {e}"
        })
    return findings
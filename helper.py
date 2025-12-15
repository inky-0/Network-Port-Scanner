import socket
import struct
import threading
import queue
import time
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from enum import Enum
from concurrent.futures import ThreadPoolExecutor, as_completed


class PortState(Enum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class PortResult:
    port: int
    state: PortState
    service: str = ""
    banner: str = ""
    version: str = ""


@dataclass
class ScanResult:
    target: str
    ip_address: str
    start_time: datetime
    end_time: Optional[datetime] = None
    ports: List[PortResult] = field(default_factory=list)
    os_guess: str = ""
    hostname: str = ""


class ServiceIdentifier:
    
    COMMON_PORTS = {
        20: "ftp-data",
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        67: "dhcp",
        68: "dhcp",
        69: "tftp",
        80: "http",
        110: "pop3",
        119: "nntp",
        123: "ntp",
        135: "msrpc",
        137: "netbios-ns",
        138: "netbios-dgm",
        139: "netbios-ssn",
        143: "imap",
        161: "snmp",
        162: "snmp-trap",
        389: "ldap",
        443: "https",
        445: "microsoft-ds",
        465: "smtps",
        514: "syslog",
        587: "submission",
        636: "ldaps",
        993: "imaps",
        995: "pop3s",
        1433: "mssql",
        1434: "mssql-udp",
        1521: "oracle",
        1723: "pptp",
        2049: "nfs",
        3306: "mysql",
        3389: "rdp",
        5432: "postgresql",
        5900: "vnc",
        5901: "vnc",
        6379: "redis",
        8080: "http-proxy",
        8443: "https-alt",
        8888: "http-alt",
        9200: "elasticsearch",
        27017: "mongodb"
    }
    
    VULNERABILITY_HINTS = {
        "ftp": ["Anonymous login possible", "Check for FTP bounce attack"],
        "ssh": ["Check SSH version for vulnerabilities", "Test for weak credentials"],
        "telnet": ["Unencrypted protocol - credentials sent in plaintext"],
        "smtp": ["Check for open relay", "User enumeration possible"],
        "dns": ["Zone transfer may be possible", "DNS amplification risk"],
        "http": ["Check for web vulnerabilities", "Directory enumeration recommended"],
        "pop3": ["Credentials sent in plaintext without SSL"],
        "imap": ["Credentials sent in plaintext without SSL"],
        "snmp": ["Default community strings", "Information disclosure"],
        "ldap": ["Anonymous bind may be enabled"],
        "microsoft-ds": ["SMB vulnerabilities", "EternalBlue check recommended"],
        "mssql": ["Default sa account", "xp_cmdshell enabled check"],
        "mysql": ["Root without password", "Remote root access"],
        "rdp": ["BlueKeep vulnerability", "Brute force susceptible"],
        "vnc": ["Authentication bypass", "Weak password common"],
        "redis": ["No authentication default", "Remote code execution risk"],
        "mongodb": ["No authentication default", "Data exposure risk"]
    }
    
    BANNER_PATTERNS = {
        "SSH": ["ssh", "openssh", "dropbear"],
        "HTTP": ["http", "apache", "nginx", "iis", "lighttpd"],
        "FTP": ["ftp", "vsftpd", "proftpd", "pure-ftpd", "filezilla"],
        "SMTP": ["smtp", "postfix", "sendmail", "exim", "exchange"],
        "MySQL": ["mysql", "mariadb"],
        "PostgreSQL": ["postgresql", "postgres"],
        "Redis": ["redis"],
        "MongoDB": ["mongodb"]
    }
    
    @classmethod
    def identify_service(cls, port: int, banner: str = "") -> Tuple[str, str]:
        service = cls.COMMON_PORTS.get(port, "unknown")
        version = ""
        
        if banner:
            banner_lower = banner.lower()
            for svc_name, patterns in cls.BANNER_PATTERNS.items():
                for pattern in patterns:
                    if pattern in banner_lower:
                        service = svc_name.lower()
                        version = cls._extract_version(banner)
                        break
        
        return service, version
    
    @classmethod
    def _extract_version(cls, banner: str) -> str:
        import re
        version_patterns = [
            r'(\d+\.\d+\.\d+[a-zA-Z0-9\-\.]*)',
            r'(\d+\.\d+[a-zA-Z0-9\-\.]*)',
            r'version[:\s]+([^\s]+)',
            r'v(\d+[^\s]*)'
        ]
        
        for pattern in version_patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        return ""
    
    @classmethod
    def get_security_notes(cls, service: str) -> List[str]:
        return cls.VULNERABILITY_HINTS.get(service, [])


class BannerGrabber:
    
    DEFAULT_TIMEOUT = 3
    
    HTTP_REQUEST = b"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SecurityScanner/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    
    PROBES = {
        21: b"",
        22: b"",
        23: b"",
        25: b"EHLO scanner\r\n",
        80: HTTP_REQUEST,
        110: b"",
        143: b"",
        443: HTTP_REQUEST,
        3306: b"",
        6379: b"INFO\r\n",
        8080: HTTP_REQUEST
    }
    
    @classmethod
    def grab_banner(cls, host: str, port: int, timeout: float = None) -> str:
        if timeout is None:
            timeout = cls.DEFAULT_TIMEOUT
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            
            probe = cls.PROBES.get(port, b"")
            if probe:
                if b"{host}" in probe:
                    probe = probe.replace(b"{host}", host.encode())
                sock.send(probe)
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return banner[:200] if banner else ""
            
        except (socket.timeout, socket.error, ConnectionRefusedError, OSError):
            return ""


class PortScanner:
    
    def __init__(self, timeout: float = 1.0, threads: int = 100):
        self.timeout = timeout
        self.threads = threads
        self.results_queue = queue.Queue()
    
    def resolve_host(self, target: str) -> Tuple[str, str]:
        try:
            ip_address = socket.gethostbyname(target)
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
            except socket.herror:
                hostname = target
            return ip_address, hostname
        except socket.gaierror:
            return "", ""
    
    def scan_port(self, host: str, port: int) -> PortResult:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            
            if result == 0:
                banner = BannerGrabber.grab_banner(host, port, self.timeout + 1)
                service, version = ServiceIdentifier.identify_service(port, banner)
                
                return PortResult(
                    port=port,
                    state=PortState.OPEN,
                    service=service,
                    banner=banner,
                    version=version
                )
            else:
                return PortResult(port=port, state=PortState.CLOSED)
                
        except socket.timeout:
            return PortResult(port=port, state=PortState.FILTERED)
        except (socket.error, OSError):
            return PortResult(port=port, state=PortState.CLOSED)
    
    def scan_range(self, host: str, ports: List[int], 
                   progress_callback=None) -> List[PortResult]:
        results = []
        completed = 0
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_port, host, port): port for port in ports}
            
            for future in as_completed(futures):
                result = future.result()
                if result.state == PortState.OPEN:
                    results.append(result)
                
                completed += 1
                if progress_callback and completed % 100 == 0:
                    progress_callback(completed, len(ports))
        
        results.sort(key=lambda x: x.port)
        return results
    
    def quick_scan(self, host: str, progress_callback=None) -> List[PortResult]:
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443
        ]
        return self.scan_range(host, common_ports, progress_callback)
    
    def full_scan(self, host: str, progress_callback=None) -> List[PortResult]:
        ports = list(range(1, 1025))
        return self.scan_range(host, ports, progress_callback)
    
    def custom_scan(self, host: str, port_spec: str, 
                    progress_callback=None) -> List[PortResult]:
        ports = self._parse_port_spec(port_spec)
        return self.scan_range(host, ports, progress_callback)
    
    def _parse_port_spec(self, spec: str) -> List[int]:
        ports = set()
        
        for part in spec.replace(" ", "").split(","):
            if "-" in part:
                start, end = part.split("-", 1)
                for p in range(int(start), int(end) + 1):
                    if 1 <= p <= 65535:
                        ports.add(p)
            else:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
        
        return sorted(ports)


class ReportGenerator:
    
    @staticmethod
    def generate_text_report(scan_result: ScanResult) -> str:
        lines = []
        lines.append("=" * 60)
        lines.append("  PORT SCAN REPORT")
        lines.append("=" * 60)
        lines.append(f"  Target:     {scan_result.target}")
        lines.append(f"  IP Address: {scan_result.ip_address}")
        lines.append(f"  Hostname:   {scan_result.hostname}")
        lines.append(f"  Scan Time:  {scan_result.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        
        duration = (scan_result.end_time - scan_result.start_time).total_seconds()
        lines.append(f"  Duration:   {duration:.2f} seconds")
        lines.append("=" * 60)
        
        open_ports = [p for p in scan_result.ports if p.state == PortState.OPEN]
        lines.append(f"\n  Open Ports: {len(open_ports)}\n")
        
        if open_ports:
            lines.append("-" * 60)
            lines.append(f"  {'PORT':<8} {'STATE':<10} {'SERVICE':<15} {'VERSION'}")
            lines.append("-" * 60)
            
            for port in open_ports:
                version = port.version[:20] if port.version else ""
                lines.append(f"  {port.port:<8} {port.state.value:<10} {port.service:<15} {version}")
            
            lines.append("-" * 60)
            
            lines.append("\n  SERVICE DETAILS:\n")
            for port in open_ports:
                lines.append(f"  Port {port.port}/{port.service}:")
                if port.banner:
                    banner_clean = port.banner.replace('\n', ' ').replace('\r', '')[:80]
                    lines.append(f"    Banner: {banner_clean}")
                
                notes = ServiceIdentifier.get_security_notes(port.service)
                if notes:
                    lines.append(f"    Security Notes:")
                    for note in notes:
                        lines.append(f"      - {note}")
                lines.append("")
        else:
            lines.append("  No open ports found.")
        
        lines.append("=" * 60)
        return "\n".join(lines)
    
    @staticmethod
    def generate_json_report(scan_result: ScanResult) -> str:
        import json
        
        data = {
            "target": scan_result.target,
            "ip_address": scan_result.ip_address,
            "hostname": scan_result.hostname,
            "scan_time": scan_result.start_time.isoformat(),
            "duration_seconds": (scan_result.end_time - scan_result.start_time).total_seconds(),
            "open_ports": [
                {
                    "port": p.port,
                    "state": p.state.value,
                    "service": p.service,
                    "version": p.version,
                    "banner": p.banner,
                    "security_notes": ServiceIdentifier.get_security_notes(p.service)
                }
                for p in scan_result.ports if p.state == PortState.OPEN
            ]
        }
        
        return json.dumps(data, indent=2)
    
    @staticmethod
    def generate_html_report(scan_result: ScanResult) -> str:
        open_ports = [p for p in scan_result.ports if p.state == PortState.OPEN]
        duration = (scan_result.end_time - scan_result.start_time).total_seconds()
        
        rows = ""
        for port in open_ports:
            notes = ServiceIdentifier.get_security_notes(port.service)
            notes_html = "<br>".join(f"• {n}" for n in notes) if notes else "None"
            banner = port.banner.replace('<', '&lt;').replace('>', '&gt;')[:100] if port.banner else "N/A"
            
            rows += f"""<tr>
                <td><strong>{port.port}</strong></td>
                <td>{port.service}</td>
                <td>{port.version or 'N/A'}</td>
                <td style="font-size:12px;">{banner}</td>
                <td style="font-size:12px;">{notes_html}</td>
            </tr>"""
        
        if not rows:
            rows = '<tr><td colspan="5" style="text-align:center;">No open ports found</td></tr>'
        
        return f"""<!DOCTYPE html>
<html><head><title>Port Scan Report - {scan_result.target}</title>
<style>
body{{font-family:Arial,sans-serif;margin:20px;background:#f5f5f5;}}
.container{{max-width:1000px;margin:0 auto;background:white;padding:20px;border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,0.1);}}
h1{{color:#333;border-bottom:2px solid #007bff;padding-bottom:10px;}}
.info{{background:#f8f9fa;padding:15px;border-radius:5px;margin:15px 0;}}
.info p{{margin:5px 0;}}
table{{width:100%;border-collapse:collapse;margin:20px 0;}}
th,td{{padding:10px;text-align:left;border-bottom:1px solid #ddd;}}
th{{background:#007bff;color:white;}}
tr:hover{{background:#f5f5f5;}}
.stat{{display:inline-block;background:#e9ecef;padding:10px 20px;border-radius:5px;margin:5px;}}
.stat strong{{font-size:24px;color:#007bff;}}
</style></head>
<body><div class="container">
<h1>Port Scan Report</h1>
<div class="info">
<p><strong>Target:</strong> {scan_result.target}</p>
<p><strong>IP Address:</strong> {scan_result.ip_address}</p>
<p><strong>Hostname:</strong> {scan_result.hostname}</p>
<p><strong>Scan Time:</strong> {scan_result.start_time.strftime('%Y-%m-%d %H:%M:%S')}</p>
</div>
<div style="text-align:center;margin:20px 0;">
<span class="stat"><strong>{len(open_ports)}</strong><br>Open Ports</span>
<span class="stat"><strong>{duration:.1f}s</strong><br>Duration</span>
</div>
<h2>Open Ports</h2>
<table><tr><th>Port</th><th>Service</th><th>Version</th><th>Banner</th><th>Security Notes</th></tr>
{rows}
</table>
<p style="color:#666;font-size:12px;">Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
</div></body></html>"""
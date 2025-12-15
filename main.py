import sys
import argparse
from datetime import datetime

from helper import (
    PortScanner,
    ScanResult,
    ReportGenerator,
    ServiceIdentifier,
    PortState
)


def print_banner():
    print("""
    ╔═══════════════════════════════════════════╗
    ║         NETWORK PORT SCANNER              ║
    ║     Service Detection & Enumeration       ║
    ╚═══════════════════════════════════════════╝
    """)


def print_progress(current: int, total: int):
    percent = (current / total) * 100
    bar_length = 30
    filled = int(bar_length * current / total)
    bar = "█" * filled + "░" * (bar_length - filled)
    print(f"\r  Scanning: [{bar}] {percent:.1f}% ({current}/{total})", end="", flush=True)


def print_results(scan_result: ScanResult, verbose: bool = False):
    open_ports = [p for p in scan_result.ports if p.state == PortState.OPEN]
    
    print("\n" + "=" * 50)
    print("  SCAN RESULTS")
    print("=" * 50)
    print(f"  Target:      {scan_result.target}")
    print(f"  IP Address:  {scan_result.ip_address}")
    print(f"  Open Ports:  {len(open_ports)}")
    
    duration = (scan_result.end_time - scan_result.start_time).total_seconds()
    print(f"  Scan Time:   {duration:.2f} seconds")
    print("=" * 50)
    
    if not open_ports:
        print("\n  No open ports found.\n")
        return
    
    print(f"\n  {'PORT':<8} {'STATE':<10} {'SERVICE':<12} {'VERSION'}")
    print("-" * 50)
    
    for port in open_ports:
        version = port.version[:15] if port.version else ""
        print(f"  {port.port:<8} {port.state.value:<10} {port.service:<12} {version}")
    
    print("-" * 50)
    
    if verbose:
        print("\n  DETAILED INFORMATION:")
        print("-" * 50)
        
        for port in open_ports:
            print(f"\n  [{port.port}] {port.service.upper()}")
            
            if port.banner:
                banner = port.banner.replace('\n', ' ').replace('\r', '')[:60]
                print(f"    Banner: {banner}")
            
            if port.version:
                print(f"    Version: {port.version}")
            
            notes = ServiceIdentifier.get_security_notes(port.service)
            if notes:
                print("    Security Notes:")
                for note in notes:
                    print(f"      ⚠ {note}")
    
    print()


def run_scan(target: str, scan_type: str, ports: str, timeout: float, 
             threads: int, verbose: bool) -> ScanResult:
    
    scanner = PortScanner(timeout=timeout, threads=threads)
    
    print(f"  Resolving target: {target}")
    ip_address, hostname = scanner.resolve_host(target)
    
    if not ip_address:
        print(f"\n  ❌ Error: Could not resolve hostname '{target}'")
        sys.exit(1)
    
    print(f"  IP Address: {ip_address}")
    print(f"  Hostname: {hostname}")
    print()
    
    scan_result = ScanResult(
        target=target,
        ip_address=ip_address,
        hostname=hostname,
        start_time=datetime.now()
    )
    
    if scan_type == "quick":
        print("  Scan Type: Quick (common ports)")
        results = scanner.quick_scan(ip_address, print_progress)
    elif scan_type == "full":
        print("  Scan Type: Full (ports 1-1024)")
        results = scanner.full_scan(ip_address, print_progress)
    elif scan_type == "custom" and ports:
        print(f"  Scan Type: Custom ({ports})")
        results = scanner.custom_scan(ip_address, ports, print_progress)
    else:
        print("  Scan Type: Quick (default)")
        results = scanner.quick_scan(ip_address, print_progress)
    
    print()
    
    scan_result.ports = results
    scan_result.end_time = datetime.now()
    
    return scan_result


def main():
    parser = argparse.ArgumentParser(
        description="Network Port Scanner - Discover open ports and services",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py scanme.nmap.org
  python main.py 192.168.1.1 --quick
  python main.py 10.0.0.1 --full
  python main.py example.com -p 22,80,443,8080
  python main.py example.com -p 1-1000 -o report.json
  python main.py example.com --html report.html -v
        """
    )
    
    parser.add_argument("target", help="Target hostname or IP address")
    
    scan_group = parser.add_mutually_exclusive_group()
    scan_group.add_argument("-q", "--quick", action="store_true",
                           help="Quick scan (22 common ports)")
    scan_group.add_argument("-f", "--full", action="store_true",
                           help="Full scan (ports 1-1024)")
    scan_group.add_argument("-p", "--ports", metavar="PORTS",
                           help="Custom ports (e.g., 22,80,443 or 1-100)")
    
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                       help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int, default=100,
                       help="Number of threads (default: 100)")
    parser.add_argument("-o", "--output", metavar="FILE",
                       help="Output JSON report to file")
    parser.add_argument("--html", metavar="FILE",
                       help="Output HTML report to file")
    parser.add_argument("-v", "--verbose", action="store_true",
                       help="Verbose output with banners and security notes")
    
    args = parser.parse_args()
    
    print_banner()
    
    if args.full:
        scan_type = "full"
    elif args.ports:
        scan_type = "custom"
    else:
        scan_type = "quick"
    
    print("  Starting scan...")
    print("-" * 50)
    
    try:
        scan_result = run_scan(
            target=args.target,
            scan_type=scan_type,
            ports=args.ports,
            timeout=args.timeout,
            threads=args.threads,
            verbose=args.verbose
        )
    except KeyboardInterrupt:
        print("\n\n  Scan cancelled by user.")
        sys.exit(0)
    except PermissionError:
        print("\n  ❌ Error: Permission denied. Try running with elevated privileges.")
        sys.exit(1)
    
    print_results(scan_result, args.verbose)
    
    if args.output:
        report = ReportGenerator.generate_json_report(scan_result)
        with open(args.output, 'w') as f:
            f.write(report)
        print(f"  JSON report saved: {args.output}")
    
    if args.html:
        report = ReportGenerator.generate_html_report(scan_result)
        with open(args.html, 'w') as f:
            f.write(report)
        print(f"  HTML report saved: {args.html}")
    
    if args.output or args.html:
        print()
    
    open_count = len([p for p in scan_result.ports if p.state == PortState.OPEN])
    return 0 if open_count == 0 else open_count


if __name__ == "__main__":
    sys.exit(main())
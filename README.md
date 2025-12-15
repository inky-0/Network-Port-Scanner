# Network Port Scanner

A Python port scanner with service detection and banner grabbing.

## Features

- TCP port scanning with multi-threading
- Service identification for 40+ common services
- Banner grabbing to detect versions
- Security notes for discovered services
- JSON and HTML report generation
- Quick, full, and custom scan modes

## Installation

```bash
git clone https://github.com/yourusername/Port-Scanner.git
cd Port-Scanner
```

No dependencies required.

## Usage

```bash
# Quick scan (common ports)
python main.py scanme.nmap.org

# Full scan (ports 1-1024)
python main.py 192.168.1.1 --full

# Custom ports
python main.py example.com -p 22,80,443,8080
python main.py example.com -p 1-100

# Generate reports
python main.py example.com -o report.json
python main.py example.com --html report.html

# Verbose output (shows banners and security notes)
python main.py example.com -v

# Adjust timeout and threads
python main.py example.com -t 2.0 --threads 50
```

## Sample Output

```
    ╔═══════════════════════════════════════════╗
    ║         NETWORK PORT SCANNER              ║
    ║     Service Detection & Enumeration       ║
    ╚═══════════════════════════════════════════╝

==================================================
  SCAN RESULTS
==================================================
  Target:      scanme.nmap.org
  IP Address:  45.33.32.156
  Open Ports:  4
  Scan Time:   3.24 seconds
==================================================

  PORT     STATE      SERVICE      VERSION
--------------------------------------------------
  22       open       ssh          OpenSSH 7.4
  80       open       http         Apache 2.4.7
  443      open       https
  8080     open       http-proxy
--------------------------------------------------
```

## Verbose Output

```bash
python main.py example.com -v
```

Shows additional details:
- Service banners
- Version information  
- Security notes and vulnerability hints

```
  [22] SSH
    Banner: SSH-2.0-OpenSSH_7.4
    Version: 7.4
    Security Notes:
      ⚠ Check SSH version for vulnerabilities
      ⚠ Test for weak credentials

  [3306] MYSQL
    Banner: 5.7.32-MySQL Community Server
    Version: 5.7.32
    Security Notes:
      ⚠ Root without password
      ⚠ Remote root access
```

## Options

| Option | Description |
|--------|-------------|
| `-q, --quick` | Quick scan (22 common ports) |
| `-f, --full` | Full scan (ports 1-1024) |
| `-p PORTS` | Custom ports (22,80 or 1-100) |
| `-t TIMEOUT` | Connection timeout (default: 1.0s) |
| `--threads N` | Thread count (default: 100) |
| `-o FILE` | Save JSON report |
| `--html FILE` | Save HTML report |
| `-v` | Verbose output |

## Legal Disclaimer

Only scan networks you own or have permission to test. Unauthorized port scanning may be illegal.

## License

MIT
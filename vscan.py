#!/usr/bin/env python3
"""
V-SCAN - Fast Multi-Threaded Port Scanner & Banner Grabber
Author  : V4MPIR3 (https://github.com/muhammadshourov404)
Version : 1.0.0
License : MIT
"""

import argparse
import concurrent.futures
import ipaddress
import socket
import ssl
import sys
import threading
import time
from datetime import datetime
from urllib.parse import urlparse

# ANSI Color Codes
RED = "\033[1;31m"
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
GRAY = "\033[0;90m"
WHITE = "\033[1;37m"
RESET = "\033[0m"

VERSION = "1.0.0"
AUTHOR = "V4MPIR3"
GITHUB = "https://github.com/muhammadshourov404"

# Top 30 common ports for fast default scan
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432,
    5900, 6379, 8000, 8080, 8443, 8888, 27017
]

print_lock = threading.Lock()
open_results = []


def show_banner():
    banner = rf"""{RED}
 __   __   ___   ___   _   _  _ 
 \ \ / /__/ __| / __| /_\ | \| |
  \ V /___\__ \| (__ / _ \| .` |
   \_/    |___/ \___/_/ \_\_|\_|{RESET} {CYAN}v{VERSION}{RESET}
{GRAY}──────────────────────────────────────────────{RESET}
 {GREEN}[+] Author  :{RESET} {RED}{AUTHOR}{RESET}
 {GREEN}[+] GitHub  :{RESET} {CYAN}{GITHUB}{RESET}
 {YELLOW}[!] Warning :{RESET} {WHITE}Use ONLY on authorized targets!{RESET}
{GRAY}──────────────────────────────────────────────{RESET}"""
    print(banner)


def clean_target(raw_target: str) -> str:
    raw_target = raw_target.strip()
    if "://" in raw_target:
        parsed = urlparse(raw_target)
        host = parsed.hostname or raw_target
    else:
        host = raw_target.split("/")[0].split(":")[0]
    return host


def resolve_target(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        try:
            return socket.gethostbyname(host)
        except socket.gaierror:
            print(f"{RED}[✘] Error: Could not resolve host '{host}'. Check domain or internet connection.{RESET}")
            sys.exit(1)


def parse_ports(port_arg: str, scan_all: bool) -> list[int]:
    if scan_all:
        return list(range(1, 65536))
    if not port_arg:
        return COMMON_PORTS

    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                start, end = map(int, part.split("-", 1))
                if 1 <= start <= end <= 65535:
                    ports.update(range(start, end + 1))
                else:
                    raise ValueError
            except ValueError:
                print(f"{RED}[✘] Invalid port range: '{part}' (Must be 1-65535){RESET}")
                sys.exit(1)
        else:
            try:
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
                else:
                    raise ValueError
            except ValueError:
                print(f"{RED}[✘] Invalid port number: '{part}'{RESET}")
                sys.exit(1)
    return sorted(ports)


def get_service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def clean_banner_text(data: bytes) -> str:
    text = data.decode("utf-8", errors="ignore").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return ""
    for line in lines:
        if line.lower().startswith("server:"):
            return line[:60]
    summary = " | ".join(lines[:2])
    return summary[:60] + ("..." if len(summary) > 60 else "")


def grab_banner(ip: str, host: str, port: int, timeout: float) -> str:
    try:
        if port in (443, 8443):
            ctx = ssl.create_default_context()
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                    ssock.sendall(req)
                    data = ssock.recv(1024)
                    return clean_banner_text(data)
        elif port in (80, 8000, 8080, 8888):
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                sock.sendall(req)
                data = sock.recv(1024)
                return clean_banner_text(data)
        else:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                try:
                    data = sock.recv(1024)
                    if data:
                        return clean_banner_text(data)
                except socket.timeout:
                    pass
                sock.sendall(b"\r\n")
                data = sock.recv(1024)
                return clean_banner_text(data)
    except Exception:
        return ""


def scan_port(ip: str, host: str, port: int, timeout: float, grab: bool):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                service = get_service_name(port)
                banner = grab_banner(ip, host, port, timeout) if grab else ""
                with print_lock:
                    open_results.append((port, service, banner))
                    banner_display = f"{GRAY}{banner}{RESET}" if banner else f"{GRAY}-{RESET}"
                    print(f" {GREEN}{str(port) + '/tcp':<10}{RESET} {CYAN}{'OPEN':<8}{RESET} {YELLOW}{service:<14}{RESET} {banner_display}")
    except Exception:
        pass


def save_output(filepath: str, host: str, ip: str, duration: float):
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(f"V-SCAN v{VERSION} Report | Author: {AUTHOR}\n")
            f.write(f"Target: {host} ({ip})\n")
            f.write(f"Date  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Time  : {duration:.2f}s\n")
            f.write("-" * 60 + "\n")
            f.write(f"{'PORT':<10} {'STATE':<8} {'SERVICE':<14} BANNER\n")
            for port, service, banner in sorted(open_results):
                f.write(f"{str(port) + '/tcp':<10} {'OPEN':<8} {service:<14} {banner or '-'}\n")
        print(f"\n{GREEN}[✔] Results saved to:{RESET} {WHITE}{filepath}{RESET}")
    except OSError as e:
        print(f"\n{RED}[✘] Could not save file: {e}{RESET}")


def main():
    parser = argparse.ArgumentParser(
        prog="v-scan",
        description=f"V-SCAN v{VERSION} - Ethical Multi-threaded Port Scanner & Banner Grabber by {AUTHOR}",
        epilog="Example: v-scan -u scanme.nmap.org -p 1-1000 -T 150"
    )
    parser.add_argument("-u", "--target", required=True, help="Authorized Target IP, Domain, or Subdomain")
    parser.add_argument("-p", "--ports", help="Port(s) to scan (e.g. 80,443 or 1-1000). Default: Top 30 ports")
    parser.add_argument("--all", action="store_true", help="Scan all 65535 TCP ports")
    parser.add_argument("-T", "--threads", type=int, default=100, help="Number of concurrent threads (Default: 100)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="Connection timeout in seconds (Default: 1.0)")
    parser.add_argument("--no-banner", action="store_true", help="Disable banner grabbing for faster scanning")
    parser.add_argument("-o", "--output", help="Save scan report to a text file")
    parser.add_argument("-v", "--version", action="version", version=f"v-scan {VERSION} by {AUTHOR}")

    args = parser.parse_args()
    show_banner()

    host = clean_target(args.target)
    ip = resolve_target(host)
    ports = parse_ports(args.ports, args.all)

    print(f" {CYAN}[*]{RESET} Target Host : {WHITE}{host}{RESET} ({CYAN}{ip}{RESET})")
    print(f" {CYAN}[*]{RESET} Total Ports : {WHITE}{len(ports)}{RESET}")
    print(f" {CYAN}[*]{RESET} Threads     : {WHITE}{args.threads}{RESET} | Timeout: {WHITE}{args.timeout}s{RESET}")
    print(f" {CYAN}[*]{RESET} Started At  : {WHITE}{datetime.now().strftime('%H:%M:%S')}{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    print(f" {WHITE}{'PORT':<10} {'STATE':<8} {'SERVICE':<14} BANNER{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")

    start_time = time.time()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
            futures = [
                executor.submit(scan_port, ip, host, port, args.timeout, not args.no_banner)
                for port in ports
            ]
            concurrent.futures.wait(futures)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] Scan interrupted by user. Exiting cleanly...{RESET}")
        sys.exit(0)

    duration = time.time() - start_time
    print(f"{GRAY}──────────────────────────────────────────────{RESET}")
    print(f" {GREEN}[✔] Scan Complete!{RESET} Found {CYAN}{len(open_results)}{RESET} open port(s) in {YELLOW}{duration:.2f}s{RESET}.\n")

    if args.output:
        save_output(args.output, host, ip, duration)


if __name__ == "__main__":
    main()

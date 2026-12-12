cat << 'EOF' > README.md
# V-SCAN (v1.0.0)
**Fast, Lightweight, Multi-Threaded Port Scanner & Banner Grabber**  
Built with ❤️ by **V4MPIR3** (`muhammadshourov404`)

---

### ⚠️ Legal & Ethical Disclaimer
> **This tool is strictly intended for educational purposes, authorized security auditing, and testing systems you own or have explicit written permission to test.** Unauthorized port scanning or network probing may be illegal in your jurisdiction. The author is not responsible for any misuse.

---

### ✨ Features
- **Zero External Dependencies:** Pure Python 3 standard library.
- **High-Speed Multi-Threading:** Fast scanning using `concurrent.futures`.
- **Smart Banner Grabbing:** Automatically grabs service banners (HTTP/HTTPS headers, SSH, FTP, etc.).
- **Flexible Target & Port Input:** Supports Domains, Subdomains, URLs, IPv4, port ranges (`1-1000`), or `--all` (`1-65535`).
- **Report Export:** Save clean scan results using `-o report.txt`.

---

### 🚀 Installation (Termux / Linux)
```bash
git clone https://github.com/muhammadshourov404/v-scan.git
cd v-scan
chmod +x vscan.py



# Help Menu
python3 vscan.py -h

# Fast scan (Top 30 common ports)
python3 vscan.py -u scanme.nmap.org

# Scan specific port range with 150 threads
python3 vscan.py -u scanme.nmap.org -p 1-1000 -T 150

# Save results to a file
python3 vscan.py -u scanme.nmap.org -o result.txt

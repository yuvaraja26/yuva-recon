"""Port & Service Inventory module — fast masscan + nmap pipeline.

Runs masscan pre-scan and nmap -sV with separate per-tool output files:
  - ports-masscan.txt
  - nmap-scan.txt
  - ports.txt
"""

from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 113, 135, 139, 143, 179,
    199, 389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636,
    646, 873, 990, 993, 995, 1025, 1026, 1027, 1433, 1434, 1521,
    1720, 1723, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2222,
    2375, 2376, 3000, 3001, 3128, 3306, 3389, 3690, 4443, 4444,
    4567, 4848, 5000, 5432, 5555, 5601, 5672, 5900, 5901, 5984,
    5985, 5986, 6379, 6443, 7001, 7002, 7071, 7443, 8000, 8001,
    8008, 8009, 8010, 8080, 8081, 8082, 8083, 8085, 8086, 8088,
    8090, 8161, 8443, 8444, 8880, 8888, 8983, 9000, 9090, 9091,
    9200, 9300, 9418, 9443, 9999, 10000, 10443, 11211, 27017, 50000,
]


class PortModule(BaseModule):
    """Enumerate ports via masscan and nmap with separate output files."""

    name = "Port Scanner"
    description = "Port/service enumeration (masscan + nmap -sV)"
    output_files = ["ports.txt", "ports-masscan.txt", "nmap-scan.txt"]

    def _masscan_prescan(self, unique_ips: List[str]) -> Dict[str, List[int]]:
        """Fast port discovery with masscan."""
        ip_ports: Dict[str, List[int]] = {}
        cmd = [
            "masscan",
            ",".join(unique_ips),
            "--top-ports", str(min(self.config.ports_top, 100)),
            "--rate", "5000",
            "--wait", "2",
            "-oG", "-",
        ]
        res = tool_runner.run(cmd, timeout=60)
        if res.success and res.lines:
            self.output.write_lines("ports-masscan.txt", res.lines)
            for line in res.lines:
                if not line.startswith("Host:"):
                    continue
                ip_match = re.match(r"Host:\s+(\S+)", line)
                ports_match = re.search(r"Ports:\s+(.*?)(?:\t|$)", line)
                if ip_match and ports_match:
                    ip = ip_match.group(1)
                    for entry in ports_match.group(1).split(","):
                        parts = entry.strip().split("/")
                        if parts and parts[0].isdigit():
                            ip_ports.setdefault(ip, []).append(int(parts[0]))
        return ip_ports

    def _nmap_scan(
        self, unique_ips: List[str], ip_to_hosts: Dict[str, List[str]],
        specific_ports: Dict[str, List[int]] | None = None,
    ) -> Tuple[Dict[str, List[int]], List[dict], int]:
        """Run nmap with service/version detection."""
        host_ports: Dict[str, List[int]] = {}
        services: List[dict] = []
        total_open = 0

        if specific_ports:
            all_ports = set()
            for ports in specific_ports.values():
                all_ports.update(ports)
            port_str = ",".join(str(p) for p in sorted(all_ports))
            ips_to_scan = list(specific_ports.keys())

            cmd = ["nmap", "-sV", "-p", port_str, "-T4", "--open", "-oG", "-"] + ips_to_scan
        else:
            cmd = ["nmap", "-sV", "--top-ports", "100", "-T4", "--open", "-oG", "-"] + unique_ips

        res = tool_runner.run(cmd, timeout=120)
        if not res.success:
            return host_ports, services, total_open

        # Detailed report file
        cmd_normal = [a for a in cmd if a not in ("-oG", "-")]
        norm_res = tool_runner.run(cmd_normal, timeout=120)
        if norm_res.success:
            self.output.write_text("nmap-scan.txt", norm_res.stdout)

        for line in res.lines:
            if not line.startswith("Host:"):
                continue
            ip_match = re.match(r"Host:\s+(\S+)", line)
            ports_match = re.search(r"Ports:\s+(.*?)(?:\t|$)", line)
            if not ip_match or not ports_match:
                continue

            ip = ip_match.group(1)
            for entry in ports_match.group(1).split(","):
                parts = entry.strip().split("/")
                if len(parts) >= 5:
                    try:
                        port = int(parts[0].strip())
                    except ValueError:
                        continue
                    if parts[1].strip() != "open":
                        continue

                    service = parts[4].strip() if len(parts) > 4 else "unknown"
                    version = parts[6].strip() if len(parts) > 6 else ""

                    total_open += 1
                    for host in ip_to_hosts.get(ip, [ip]):
                        host_ports.setdefault(host, []).append(port)

                    services.append({
                        "host": ip,
                        "hostnames": ip_to_hosts.get(ip, [ip]),
                        "port": port,
                        "service": service,
                        "version": version,
                    })

        return host_ports, services, total_open

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        host_ip_map: Dict[str, str] = {}

        for url in live_hosts[:20]:  # Cap to top 20 hosts for port scan speed
            hostname = urlparse(url).hostname
            if hostname:
                try:
                    host_ip_map[hostname] = socket.gethostbyname(hostname)
                except Exception:
                    continue

        try:
            host_ip_map[target] = socket.gethostbyname(target)
        except Exception:
            pass

        unique_ips = list(set(host_ip_map.values()))
        ip_to_hosts: Dict[str, List[str]] = {}
        for host, ip in host_ip_map.items():
            ip_to_hosts.setdefault(ip, []).append(host)

        if not unique_ips:
            return {"host_ports": {}, "service_count": 0, "total_open": 0, "services": []}

        has_masscan = tool_runner.is_available("masscan")
        has_nmap = tool_runner.is_available("nmap")

        if has_masscan and has_nmap:
            masscan_ports = self._masscan_prescan(unique_ips)
            if masscan_ports:
                host_ports, services, total_open = self._nmap_scan(unique_ips, ip_to_hosts, specific_ports=masscan_ports)
            else:
                host_ports, services, total_open = self._nmap_scan(unique_ips, ip_to_hosts)
        elif has_nmap:
            host_ports, services, total_open = self._nmap_scan(unique_ips, ip_to_hosts)
        else:
            host_ports, services, total_open = {}, [], 0

        lines: List[str] = []
        lines.append("Port Scan Results")
        lines.append("=" * 60)
        for svc in sorted(services, key=lambda x: (x["host"], x["port"])):
            hosts = ", ".join(svc["hostnames"])
            lines.append(f"  {hosts} ({svc['host']}):{svc['port']}  [{svc['service']}] {svc.get('version', '')}")
        lines.append(f"\nTotal open ports: {total_open}")

        self.output.write_text("ports.txt", "\n".join(lines))
        self.display.module_result("Open ports found", total_open)

        return {"host_ports": host_ports, "service_count": len(services), "total_open": total_open, "services": services}

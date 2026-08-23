"""Admin Surface Discovery module — gobuster / ffuf + path probing.

Runs gobuster / ffuf directory brute-forcing and admin probing with output files:
  - admin-gobuster.txt
  - admin-panels.txt
"""

from __future__ import annotations

import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

ADMIN_PATHS = [
    "/admin", "/admin/", "/administrator", "/login", "/signin",
    "/wp-admin", "/wp-login.php", "/dashboard", "/panel", "/console",
    "/api/swagger", "/swagger-ui", "/_admin", "/graphql", "/actuator",
]

LOGIN_KEYWORDS = ["login", "sign in", "signin", "password", "username"]


class AdminModule(BaseModule):
    """Identify login/admin interfaces with dedicated gobuster output files."""

    name = "Admin Panels"
    description = "Admin discovery (gobuster + path probing)"
    output_files = ["admin-panels.txt", "admin-gobuster.txt"]

    def _gobuster_scan(self, host_url: str) -> List[Tuple[str, str, int]]:
        findings = []
        wordlist = "/usr/share/wordlists/dirb/common.txt"
        if not os.path.exists(wordlist):
            return findings

        res = tool_runner.run([
            "gobuster", "dir", "-u", host_url,
            "-w", wordlist, "-t", "20", "-q", "--no-color",
            "--timeout", "3s", "-s", "200,204,301,302,307,401,403", "--no-error",
        ], timeout=45)

        if res.success and res.lines:
            self.output.write_lines("admin-gobuster.txt", res.lines)
            for line in res.lines:
                if match := re.match(r'(/\S+)\s+\(Status:\s*(\d+)\)', line):
                    findings.append((host_url, match.group(1), int(match.group(2))))
        return findings

    def _check_path(self, base_url: str, path: str) -> Tuple[str, str, int, bool] | None:
        url = f"{base_url.rstrip('/')}{path}"
        try:
            resp = self._safe_head(url, allow_redirects=True)
            if resp.status_code in (200, 301, 302, 401, 403):
                has_login = False
                if resp.status_code == 200:
                    try:
                        g = self._safe_request(url, timeout=5)
                        has_login = any(kw in g.text[:10000].lower() for kw in LOGIN_KEYWORDS)
                    except Exception:
                        pass
                return (base_url, path, resp.status_code, has_login)
        except Exception:
            pass
        return None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        if not live_hosts:
            return {"admin_panels": []}

        admin_panels, all_findings, dir_findings = [], [], []

        if tool_runner.is_available("gobuster") and os.path.exists("/usr/share/wordlists/dirb/common.txt"):
            self.display.progress_item(f"Running gobuster directory scan on primary host…")
            dir_findings = self._gobuster_scan(live_hosts[0])
            if dir_findings:
                self.display.module_result("gobuster directories", len(dir_findings))

        self.display.progress_item(f"Probing {len(live_hosts[:10])} hosts × {len(ADMIN_PATHS)} admin paths…")
        with ThreadPoolExecutor(max_workers=min(self.config.threads, 20)) as pool:
            futures = {pool.submit(self._check_path, host, path): (host, path) for host in live_hosts[:10] for path in ADMIN_PATHS}
            for future in as_completed(futures):
                if res := future.result():
                    all_findings.append(res)
                    admin_panels.append(urlparse(res[0]).hostname or res[0])

        lines = ["Admin Panel & Directory Discovery Report", "=" * 60]
        if dir_findings:
            lines.append("\n── Gobuster Directory Brute-force ──")
            for h, p, s in dir_findings:
                lines.append(f"  {h} -> {p} (HTTP {s})")
        if all_findings:
            lines.append("\n── Admin Path Probing ──")
            for base_url, path, status, login in all_findings:
                tag = " [LOGIN FORM]" if login else ""
                lines.append(f"  {base_url} -> {path} (HTTP {status}){tag}")

        self.output.write_text("admin-panels.txt", "\n".join(lines))
        self.display.module_result("Admin interfaces found", len(all_findings) + len(dir_findings))

        return {"admin_panels": list(set(admin_panels)), "directory_findings": dir_findings}

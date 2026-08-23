"""Live Host Discovery module — high-performance httpx web service probing.

Uses httpx to probe active, resolving subdomains with high concurrency (100 threads).
Saves dedicated per-tool output files (live-httpx.txt and live.txt).
"""

from __future__ import annotations

import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List
from urllib.parse import urlparse

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule


class LiveHostModule(BaseModule):
    """Identify responsive web services via httpx or Python probing."""

    name = "Live Hosts"
    description = "Live host discovery (high-speed httpx probe)"
    output_files = ["live.txt", "live-httpx.txt"]

    def _probe_python(self, host: str) -> str | None:
        """Fallback Python HTTP/HTTPS probe."""
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                resp = self._safe_head(url, allow_redirects=True)
                if resp.status_code < 600:
                    return url
            except Exception:
                continue
        return None

    def _httpx_probe(self, subdomains: List[str]) -> tuple[List[str], Dict[str, dict]]:
        """Use httpx to probe subdomains at 100 threads."""
        live_hosts: List[str] = []
        host_details: Dict[str, dict] = {}

        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            tmp.write("\n".join(subdomains) + "\n")
            tmp.close()

            # Higher thread count (100) and strict timeout (5s) for speed
            cmd = [
                "httpx",
                "-l", tmp.name,
                "-silent",
                "-status-code",
                "-title",
                "-tech-detect",
                "-content-length",
                "-follow-redirects",
                "-threads", "100",
                "-timeout", "5",
                "-no-color",
            ]

            result = tool_runner.run(cmd, timeout=120)

            if result.success and result.stdout.strip():
                httpx_lines = []
                for line in result.lines:
                    parsed = self._parse_httpx_line(line)
                    if parsed:
                        url = parsed["url"]
                        live_hosts.append(url)
                        host_details[url] = parsed
                        httpx_lines.append(line)

                if httpx_lines:
                    self.output.write_lines("live-httpx.txt", httpx_lines)
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)

        return live_hosts, host_details

    @staticmethod
    def _parse_httpx_line(line: str) -> dict | None:
        """Parse a single httpx output line."""
        if not line.strip():
            return None

        parts = line.split()
        if not parts or not parts[0].startswith(("http://", "https://")):
            return None

        url = parts[0].strip()
        brackets = re.findall(r"\[([^\]]*)\]", line)

        status = 0
        title = ""
        tech: List[str] = []
        content_length = 0

        for i, val in enumerate(brackets):
            val = val.strip()
            if i == 0:
                try:
                    status = int(val)
                except ValueError:
                    pass
            elif i == 1:
                title = val
            elif i == 2:
                tech = [t.strip() for t in val.split(",") if t.strip()]
            elif i == 3:
                try:
                    content_length = int(val)
                except ValueError:
                    pass

        return {
            "url": url,
            "status": status,
            "title": title,
            "tech": tech,
            "content_length": content_length,
        }

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        # Prefer pre-filtered resolving subdomains from dnsx for speed
        subdomains = context.get("subdomains", {}).get("resolving_subdomains", [])
        if not subdomains:
            subdomains = context.get("subdomains", {}).get("subdomains", [target])

        # Limit max targets for httpx if excessive to prevent hanging
        subdomains_to_probe = subdomains[:5000]

        self.display.progress_item(f"Probing {len(subdomains_to_probe)} resolving hosts (100 threads)…")
        host_details: Dict[str, dict] = {}

        if tool_runner.is_available("httpx"):
            live_hosts, host_details = self._httpx_probe(subdomains_to_probe)
        else:
            live_hosts: List[str] = []
            with ThreadPoolExecutor(max_workers=min(self.config.threads, 50)) as pool:
                futures = {pool.submit(self._probe_python, host): host for host in subdomains_to_probe}
                for future in as_completed(futures):
                    if result := future.result():
                        live_hosts.append(result)

        live_hosts.sort()

        output_lines: List[str] = []
        for url in live_hosts:
            details = host_details.get(url, {})
            status = details.get("status", "")
            title = details.get("title", "")
            output_lines.append(f"{url} [{status}] [{title}]" if status or title else url)

        count = self.output.write_lines("live.txt", output_lines)
        self.display.module_result("Live hosts discovered", count)

        return {"live_hosts": live_hosts, "host_details": host_details}

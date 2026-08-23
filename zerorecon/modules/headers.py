"""Security Header Review module — analyze HTTP security headers."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from zerorecon.modules.base import BaseModule

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Access-Control-Allow-Origin",
]

GRADES = {8: "A+", 7: "A", 6: "B", 5: "C", 4: "D", 3: "D", 2: "F", 1: "F", 0: "F"}


class HeaderModule(BaseModule):
    """Collect and summarize HTTP security headers."""

    name = "Security Headers"
    description = "HTTP security header analysis"
    output_files = ["headers.txt"]

    def _check_host(self, url: str) -> Tuple[str, Dict[str, str | None], int]:
        """Check security headers for a single host."""
        headers_found: Dict[str, str | None] = {}
        missing = 0

        try:
            resp = self._safe_request(url, timeout=self.config.timeout)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}

            for header in SECURITY_HEADERS:
                val = resp_headers.get(header.lower())
                if val:
                    headers_found[header] = val
                else:
                    headers_found[header] = None
                    missing += 1
        except Exception:
            for header in SECURITY_HEADERS:
                headers_found[header] = None
                missing += 1

        return url, headers_found, missing

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        if not live_hosts:
            self.display.module_warning("No live hosts for header analysis")
            return {"headers": {}, "hosts_missing_headers": {}}

        self.display.progress_item(f"Analyzing security headers for {len(live_hosts)} hosts…")

        all_headers: Dict[str, Dict[str, str | None]] = {}
        hosts_missing: Dict[str, int] = {}

        with ThreadPoolExecutor(max_workers=min(self.config.threads, 20)) as pool:
            futures = {pool.submit(self._check_host, url): url for url in live_hosts}
            for future in as_completed(futures):
                url, headers_found, missing = future.result()
                hostname = urlparse(url).hostname or url
                all_headers[hostname] = headers_found
                hosts_missing[hostname] = missing

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        lines.append("Security Header Analysis Report")
        lines.append("=" * 60)
        lines.append("")

        for host in sorted(all_headers.keys()):
            headers = all_headers[host]
            missing = hosts_missing[host]
            present = len(SECURITY_HEADERS) - missing
            grade_key = min(present, 8)
            grade = GRADES.get(grade_key, "F")

            lines.append(f"  {host}  [Grade: {grade}]")
            lines.append(f"  {'─' * 45}")

            for header, value in headers.items():
                if value:
                    lines.append(f"    ✓ {header}: {value[:80]}")
                else:
                    lines.append(f"    ✗ {header}: MISSING")
            lines.append("")

        # Summary
        total_hosts = len(all_headers)
        good = sum(1 for m in hosts_missing.values() if m <= 2)
        poor = sum(1 for m in hosts_missing.values() if m >= 5)

        lines.append(f"Summary: {total_hosts} hosts analyzed")
        lines.append(f"  Good (≤2 missing): {good}")
        lines.append(f"  Poor (≥5 missing): {poor}")

        self.output.write_text("headers.txt", "\n".join(lines))
        self.display.module_result("Hosts analyzed", total_hosts)
        if poor:
            self.display.module_warning(f"{poor} hosts with poor security headers")

        return {"headers": all_headers, "hosts_missing_headers": hosts_missing}

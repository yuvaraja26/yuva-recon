"""JavaScript Intelligence module — katana-enhanced JS discovery and endpoint extraction.

Uses katana (when available) for JavaScript crawling alongside HTML-based
JS extraction, then downloads and analyzes JS files for API endpoints.
"""

from __future__ import annotations

import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Set
from urllib.parse import urlparse, urljoin

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

# Regex patterns for endpoint extraction from JS content
ENDPOINT_PATTERNS = [
    # Absolute URLs
    re.compile(r'["\']https?://[^"\'>\s]{5,}["\']'),
    # Relative API paths
    re.compile(r'["\'](/(?:api|v[0-9]+|graphql|rest|auth|oauth|admin|user|account|login|register|search|upload|download|webhook|callback)[/][^"\'>\s]{2,})["\']'),
    # General relative paths
    re.compile(r'["\'](/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_.-]+){1,})["\']'),
    # Fetch/axios patterns
    re.compile(r'(?:fetch|axios|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*["`\']([^"`\']+)["`\']'),
    # XMLHttpRequest
    re.compile(r'\.open\s*\(\s*["\'][A-Z]+["\']\s*,\s*["\']([^"\']+)["\']'),
]


def _sanitize_js_filename(url: str) -> str:
    """Create a safe filename from a JS URL."""
    parsed = urlparse(url)
    name = parsed.hostname or "unknown"
    path = parsed.path.replace("/", "_").strip("_")
    if not path.endswith(".js"):
        path += ".js"
    return f"{name}_{path}"[:120]


class JavaScriptModule(BaseModule):
    """Collect JavaScript files and extract referenced endpoints and URLs."""

    name = "JavaScript Intelligence"
    description = "JS analysis and endpoint extraction (katana + HTML)"
    output_files = ["javascript/"]

    def _extract_js_urls(self, url: str, html: str) -> Set[str]:
        """Extract JavaScript URLs from HTML source."""
        js_urls: Set[str] = set()

        # <script src="...">
        for match in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE):
            src = match.group(1)
            if src.endswith(".js") or ".js?" in src:
                full = urljoin(url, src)
                js_urls.add(full)

        return js_urls

    def _katana_js_discovery(self, live_hosts: List[str]) -> Set[str]:
        """Use katana to discover JS files via crawling."""
        js_urls: Set[str] = set()

        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(
                mode="w", suffix=".txt", delete=False,
            )
            tmp.write("\n".join(live_hosts) + "\n")
            tmp.close()

            result = tool_runner.run(
                [
                    "katana",
                    "-list", tmp.name,
                    "-silent",
                    "-jc",                     # JavaScript crawling
                    "-d", "2",                 # Depth 2
                    "-ef", "css,png,jpg,gif,svg,ico,woff,woff2,ttf,eot",
                    "-ct", "60",               # Crawl timeout per host
                    "-no-color",
                ],
                timeout=180,
            )

            if result.success:
                for line in result.lines:
                    line = line.strip()
                    if line.startswith(("http://", "https://")):
                        # Filter for JS files
                        path = urlparse(line).path.lower()
                        if path.endswith(".js") or ".js?" in line.lower():
                            js_urls.add(line)
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)

        return js_urls

    def _download_js(self, js_url: str, js_dir: str) -> tuple[str, str, str | None]:
        """Download a JS file. Returns (url, filepath, content)."""
        try:
            resp = self._safe_request(js_url, timeout=15)
            if resp.status_code == 200 and len(resp.text) > 10:
                filename = _sanitize_js_filename(js_url)
                filepath = os.path.join(js_dir, filename)
                with open(filepath, "w", encoding="utf-8", errors="replace") as f:
                    f.write(resp.text)
                return js_url, filepath, resp.text
        except Exception:
            pass
        return js_url, "", None

    def _extract_endpoints(self, content: str) -> Set[str]:
        """Extract endpoints from JS content."""
        endpoints: Set[str] = set()
        for pattern in ENDPOINT_PATTERNS:
            for match in pattern.finditer(content):
                raw = match.group(1) if match.lastindex else match.group(0)
                # Clean quotes
                raw = raw.strip("\"'`")
                if raw and len(raw) > 3 and not raw.startswith("//"):
                    endpoints.add(raw)
        return endpoints

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        all_urls = context.get("urls", {}).get("urls", [])
        js_dir = self.output.subdir("javascript")

        js_urls: Set[str] = set()

        # ── 1. Katana JS discovery (if available) ────────────────────────
        if tool_runner.is_available("katana") and live_hosts:
            self.display.progress_item("Running katana for JS file discovery…")
            katana_js = self._katana_js_discovery(live_hosts)
            js_urls.update(katana_js)
            if katana_js:
                self.display.module_result("katana JS files found", len(katana_js))
        elif not tool_runner.is_available("katana"):
            self.display.progress_item("katana not found — skipping JS crawling")

        # ── 2. Collect JS URLs from collected URLs ───────────────────────
        self.display.progress_item("Extracting JS URLs from collected data…")
        for url in all_urls:
            if url.endswith(".js") or ".js?" in url:
                js_urls.add(url)

        # ── 3. Extract JS URLs from live host HTML ───────────────────────
        for host_url in live_hosts:
            try:
                resp = self._safe_request(host_url, timeout=self.config.timeout)
                extracted = self._extract_js_urls(host_url, resp.text[:200_000])
                js_urls.update(extracted)
            except Exception:
                continue

        self.display.module_result("Total JS files found", len(js_urls))

        # ── 4. Download JS files ─────────────────────────────────────────
        self.display.progress_item(f"Downloading {len(js_urls)} JS files…")
        all_endpoints: Set[str] = set()
        hosts_with_endpoints: Set[str] = set()
        downloaded: List[str] = []

        # Limit to prevent excessive downloads
        js_urls_list = sorted(js_urls)[:200]

        with ThreadPoolExecutor(max_workers=min(self.config.threads, 15)) as pool:
            futures = {
                pool.submit(self._download_js, url, js_dir): url
                for url in js_urls_list
            }
            for future in as_completed(futures):
                url, filepath, content = future.result()
                if content:
                    downloaded.append(url)
                    endpoints = self._extract_endpoints(content)
                    if endpoints:
                        all_endpoints.update(endpoints)
                        host = urlparse(url).hostname
                        if host:
                            hosts_with_endpoints.add(host)

        # ── 5. Write endpoint summary ────────────────────────────────────
        lines: List[str] = []
        lines.append(f"JavaScript Endpoint Extraction")
        lines.append("=" * 60)
        lines.append(f"JS files analyzed: {len(downloaded)}")
        lines.append(f"Endpoints found: {len(all_endpoints)}")
        lines.append("")
        for ep in sorted(all_endpoints):
            lines.append(f"  {ep}")

        endpoint_path = os.path.join(js_dir, "endpoints.txt")
        with open(endpoint_path, "w") as f:
            f.write("\n".join(lines))

        self.display.module_result("JS files downloaded", len(downloaded))
        self.display.module_result("Endpoints extracted", len(all_endpoints))

        return {
            "js_files": downloaded,
            "endpoints": sorted(all_endpoints),
            "hosts_with_endpoints": hosts_with_endpoints,
        }

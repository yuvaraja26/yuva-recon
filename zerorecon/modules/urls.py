"""URL Collection module — ultra-fast parallel URL discovery pipeline.

Executes katana, gau, waybackurls, gospider, and archive APIs in PARALLEL.
Saves separate per-tool output files for each pipeline phase:
  - urls-katana.txt
  - urls-gau.txt
  - urls-wayback.txt
  - urls-gospider.txt
  - urls.txt (consolidated & deduplicated)
"""

from __future__ import annotations

import json
import os
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".bmp", ".webp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".avi", ".mov", ".wmv",
}


class UrlModule(BaseModule):
    """Gather URLs with parallel tool execution and per-tool artifact output files."""

    name = "URL Collection"
    description = "Parallel URL discovery (katana + gau + waybackurls + gospider)"
    output_files = [
        "urls.txt",
        "urls-katana.txt",
        "urls-gau.txt",
        "urls-wayback.txt",
        "urls-gospider.txt",
    ]

    def _run_katana(self, live_hosts: List[str]) -> Set[str]:
        if not tool_runner.is_available("katana") or not live_hosts:
            return set()
        tmp = None
        urls = set()
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            tmp.write("\n".join(live_hosts[:15]) + "\n")
            tmp.close()

            res = tool_runner.run([
                "katana", "-list", tmp.name, "-silent",
                "-jc", "-d", "2", "-ct", "30", "-timeout", "5", "-no-color",
            ], timeout=60)

            if res.success:
                urls = {line for line in res.lines if line.startswith(("http://", "https://"))}
                if urls:
                    self.output.write_lines("urls-katana.txt", sorted(urls))
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)
        return urls

    def _run_gau(self, target: str) -> Set[str]:
        if not tool_runner.is_available("gau"):
            return set()
        res = tool_runner.run(["gau", "--threads", "10", "--timeout", "30", "--subs", target], timeout=45)
        urls = {line for line in res.lines if line.startswith(("http://", "https://"))}
        if urls:
            self.output.write_lines("urls-gau.txt", sorted(urls))
        return urls

    def _run_waybackurls(self, target: str) -> Set[str]:
        if not tool_runner.is_available("waybackurls"):
            return set()
        res = tool_runner.run(["waybackurls", target], timeout=45)
        urls = {line for line in res.lines if line.startswith(("http://", "https://"))}
        if urls:
            self.output.write_lines("urls-wayback.txt", sorted(urls))
        return urls

    def _run_gospider(self, live_hosts: List[str]) -> Set[str]:
        if not tool_runner.is_available("gospider") or not live_hosts:
            return set()
        tmp = None
        urls = set()
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            tmp.write("\n".join(live_hosts[:10]) + "\n")
            tmp.close()

            res = tool_runner.run([
                "gospider", "-S", tmp.name, "--depth", "1",
                "-t", "5", "--no-redirect", "-q",
            ], timeout=60)

            if res.success:
                for line in res.lines:
                    for part in line.split():
                        if part.startswith(("http://", "https://")):
                            urls.add(part)
                if urls:
                    self.output.write_lines("urls-gospider.txt", sorted(urls))
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)
        return urls

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        all_urls: Set[str] = set()
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])

        self.display.progress_item("Running URL crawlers and passive engines in parallel…")

        with ThreadPoolExecutor(max_workers=4) as pool:
            f_katana = pool.submit(self._run_katana, live_hosts)
            f_gau = pool.submit(self._run_gau, target)
            f_wb = pool.submit(self._run_waybackurls, target)
            f_gospider = pool.submit(self._run_gospider, live_hosts)

            for future, name in [
                (f_katana, "katana"),
                (f_gau, "gau"),
                (f_wb, "waybackurls"),
                (f_gospider, "gospider"),
            ]:
                try:
                    res = future.result()
                    if res:
                        all_urls.update(res)
                        self.display.module_result(f"{name} URLs", len(res))
                except Exception as exc:
                    self.display.module_warning(f"{name} error: {exc}")

        # Filter out static binary assets
        filtered: Set[str] = set()
        for url in all_urls:
            path = urlparse(url).path.lower()
            ext = "." + path.rsplit(".", 1)[-1] if "." in path.split("/")[-1] else ""
            if ext not in STATIC_EXTENSIONS:
                filtered.add(url)

        host_url_count: Dict[str, int] = {}
        for url in filtered:
            host = urlparse(url).hostname or ""
            host_url_count[host] = host_url_count.get(host, 0) + 1

        sorted_urls = sorted(filtered)
        count = self.output.write_lines("urls.txt", sorted_urls)
        self.display.module_result("Total unique URLs (filtered)", count)

        return {"urls": sorted_urls, "host_url_count": host_url_count}

"""Subdomain Discovery module — ultra-fast parallel subdomain enumeration.

Executes subfinder, assetfinder, findomain, crt.sh, HackerTarget, AlienVault OTX,
and URLScan.io in PARALLEL via ThreadPoolExecutor. Saves individual tool results
to separate output files, filters resolving hosts with dnsx, and outputs the final
deduplicated subdomains list.
"""

from __future__ import annotations

import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Set

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

# Built-in subdomain wordlist for DNS brute-forcing
SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "admin", "blog", "dev", "staging", "api", "app",
    "test", "portal", "shop", "store", "secure", "vpn", "m", "mobile",
    "remote", "server", "cloud", "git", "jenkins", "jira", "confluence",
    "wiki", "docs", "support", "help", "status", "monitor", "grafana",
    "kibana", "elastic", "db", "database", "mysql", "postgres", "redis",
    "cache", "cdn", "assets", "static", "media", "images", "img", "video",
    "files", "download", "upload", "backup", "bak", "old", "new", "beta",
    "alpha", "demo", "sandbox", "uat", "qa", "ci", "cd", "deploy",
    "proxy", "gateway", "edge", "lb", "ns1", "ns2", "ns3", "dns",
    "mx", "smtp", "pop", "imap", "webmail", "outlook", "exchange",
    "sso", "auth", "login", "id", "oauth", "accounts", "account",
    "dashboard", "panel", "console", "manage", "management", "internal",
    "intranet", "extranet", "corp", "corporate", "office", "erp", "crm",
    "hr", "finance", "billing", "pay", "payment", "checkout", "order",
    "search", "elasticsearch", "solr", "analytics", "track", "tracking",
    "log", "logs", "syslog", "nagios", "zabbix", "prometheus",
    "registry", "repo", "npm", "docker", "k8s", "kubernetes",
    "stage", "stg", "prod", "production", "preview", "www2",
]


class SubdomainModule(BaseModule):
    """Parallel subdomain collection with separate per-tool output files."""

    name = "Subdomains"
    description = "Parallel discovery (subfinder + findomain + assetfinder + APIs + dnsx)"
    output_files = [
        "subdomains.txt",
        "subdomains-subfinder.txt",
        "subdomains-findomain.txt",
        "subdomains-assetfinder.txt",
        "subdomains-crtsh.txt",
        "subdomains-resolved.txt",
    ]

    def _clean_subdomain(self, name: str, target: str) -> str | None:
        """Validate and clean a subdomain string."""
        name = name.strip().lower().lstrip("*.")
        if not name:
            return None
        if name.endswith(f".{target}") or name == target:
            return name
        return None

    # ── Individual Passive Source Handlers ────────────────────────────────

    def _run_subfinder(self, target: str) -> Set[str]:
        if not tool_runner.is_available("subfinder"):
            return set()
        res = tool_runner.run(["subfinder", "-d", target, "-silent", "-t", "50"], timeout=60)
        found = {clean for line in res.lines if (clean := self._clean_subdomain(line, target))}
        if found:
            self.output.write_lines("subdomains-subfinder.txt", sorted(found))
        return found

    def _run_findomain(self, target: str) -> Set[str]:
        if not tool_runner.is_available("findomain"):
            return set()
        res = tool_runner.run(["findomain", "-t", target, "-q"], timeout=45)
        found = {clean for line in res.lines if (clean := self._clean_subdomain(line, target))}
        if found:
            self.output.write_lines("subdomains-findomain.txt", sorted(found))
        return found

    def _run_assetfinder(self, target: str) -> Set[str]:
        if not tool_runner.is_available("assetfinder"):
            return set()
        res = tool_runner.run(["assetfinder", "--subs-only", target], timeout=45)
        found = {clean for line in res.lines if (clean := self._clean_subdomain(line, target))}
        if found:
            self.output.write_lines("subdomains-assetfinder.txt", sorted(found))
        return found

    def _run_crtsh(self, target: str) -> Set[str]:
        found = set()
        try:
            resp = self._safe_request(f"https://crt.sh/?q=%25.{target}&output=json", timeout=20)
            if resp.status_code == 200:
                for entry in resp.json():
                    for name in entry.get("name_value", "").split("\n"):
                        if clean := self._clean_subdomain(name, target):
                            found.add(clean)
        except Exception:
            pass
        if found:
            self.output.write_lines("subdomains-crtsh.txt", sorted(found))
        return found

    def _run_hackertarget(self, target: str) -> Set[str]:
        found = set()
        try:
            resp = self._safe_request(f"https://api.hackertarget.com/hostsearch/?q={target}", timeout=15)
            if resp.status_code == 200 and "error" not in resp.text.lower():
                for line in resp.text.strip().split("\n"):
                    parts = line.split(",")
                    if parts and (clean := self._clean_subdomain(parts[0], target)):
                        found.add(clean)
        except Exception:
            pass
        return found

    def _run_alienvault(self, target: str) -> Set[str]:
        found = set()
        try:
            resp = self._safe_request(f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns", timeout=15)
            if resp.status_code == 200:
                for entry in resp.json().get("passive_dns", []):
                    if clean := self._clean_subdomain(entry.get("hostname", ""), target):
                        found.add(clean)
        except Exception:
            pass
        return found

    def _run_urlscan(self, target: str) -> Set[str]:
        found = set()
        try:
            resp = self._safe_request(f"https://urlscan.io/api/v1/search/?q=domain:{target}&size=500", timeout=15)
            if resp.status_code == 200:
                for item in resp.json().get("results", []):
                    if clean := self._clean_subdomain(item.get("page", {}).get("domain", ""), target):
                        found.add(clean)
        except Exception:
            pass
        return found

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        all_found: Set[str] = set()

        self.display.progress_item("Running passive subdomain discovery tools in parallel…")

        # ── 1. Execute all passive sources concurrently ───────────────────
        sources = {
            "subfinder": self._run_subfinder,
            "findomain": self._run_findomain,
            "assetfinder": self._run_assetfinder,
            "crt.sh": self._run_crtsh,
            "HackerTarget": self._run_hackertarget,
            "AlienVault OTX": self._run_alienvault,
            "URLScan.io": self._run_urlscan,
        }

        with ThreadPoolExecutor(max_workers=len(sources)) as pool:
            futures = {pool.submit(func, target): name for name, func in sources.items()}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    res = future.result()
                    if res:
                        all_found.update(res)
                        self.display.module_result(f"{name} subdomains", len(res))
                except Exception as exc:
                    self.display.module_warning(f"{name} error: {exc}")

        # ── 2. Fast DNS Brute-force ───────────────────────────────────────
        self.display.progress_item("DNS brute-forcing top common subdomains…")
        brute_found = set()

        def resolve_subdomain(prefix: str) -> str | None:
            candidate = f"{prefix}.{target}"
            try:
                socket.getaddrinfo(candidate, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
                return candidate
            except (socket.gaierror, OSError):
                return None

        with ThreadPoolExecutor(max_workers=min(self.config.threads, 50)) as pool:
            futures = {pool.submit(resolve_subdomain, prefix): prefix for prefix in SUBDOMAIN_WORDLIST}
            for future in as_completed(futures):
                if result := future.result():
                    brute_found.add(result)

        if brute_found:
            all_found.update(brute_found)
            self.display.module_result("DNS brute-force hits", len(brute_found))

        all_found.add(target)
        subdomains = sorted(all_found)
        count = self.output.write_lines("subdomains.txt", subdomains)
        self.display.module_result("Total passive subdomains", count)

        # ── 3. High-Speed DNS Resolution via dnsx ─────────────────────────
        resolving_subdomains = list(subdomains)
        if tool_runner.is_available("dnsx") and len(subdomains) > 0:
            self.display.progress_item(f"Fast DNS resolution filtering via dnsx ({len(subdomains)} candidates)…")
            res = tool_runner.run_with_stdin_file(
                ["dnsx", "-l", "{INPUT_FILE}", "-silent", "-threads", "100", "-a", "-resp-only"],
                subdomains,
                timeout=90,
            )
            if res.success and res.lines:
                # dnsx stdout with -a -resp-only: hostname [IP] or hostname
                resolved_set = set()
                for line in res.lines:
                    parts = line.split()
                    if parts and (clean := self._clean_subdomain(parts[0], target)):
                        resolved_set.add(clean)
                if resolved_set:
                    resolving_subdomains = sorted(resolved_set)
                    self.output.write_lines("subdomains-resolved.txt", resolving_subdomains)
                    self.display.module_result("Live resolving subdomains (dnsx)", len(resolving_subdomains))

        return {
            "subdomains": subdomains,
            "resolving_subdomains": resolving_subdomains,
        }

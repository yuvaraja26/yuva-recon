"""DNS Intelligence module — comprehensive DNS record collection."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List

from zerorecon.modules.base import BaseModule

RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]


class DnsIntelModule(BaseModule):
    """Gather A, AAAA, MX, TXT, NS, CNAME, and SOA records."""

    name = "DNS Intelligence"
    description = "Comprehensive DNS record collection"
    output_files = ["dns-info.txt"]

    def _resolve(self, domain: str) -> Dict[str, List[str]]:
        """Resolve all record types for a single domain."""
        import dns.resolver

        records: Dict[str, List[str]] = {}
        for rtype in RECORD_TYPES:
            try:
                answers = dns.resolver.resolve(domain, rtype, lifetime=self.config.timeout)
                records[rtype] = [str(rdata) for rdata in answers]
            except Exception:
                continue
        return records

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        subdomains = context.get("subdomains", {}).get("subdomains", [target])
        # Always include root domain first
        domains = [target] + [s for s in subdomains if s != target]

        self.display.progress_item(f"Resolving DNS for {len(domains)} domains…")

        all_records: Dict[str, Dict[str, List[str]]] = {}

        with ThreadPoolExecutor(max_workers=min(self.config.threads, 20)) as pool:
            futures = {pool.submit(self._resolve, domain): domain for domain in domains}
            for future in as_completed(futures):
                domain = futures[future]
                try:
                    result = future.result()
                    if result:
                        all_records[domain] = result
                except Exception:
                    continue

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        total_records = 0
        for domain in sorted(all_records.keys()):
            lines.append(f"{'=' * 60}")
            lines.append(f"  {domain}")
            lines.append(f"{'=' * 60}")
            for rtype, values in sorted(all_records[domain].items()):
                for val in values:
                    lines.append(f"  {rtype:6s}  {val}")
                    total_records += 1
            lines.append("")

        self.output.write_text("dns-info.txt", "\n".join(lines))
        self.display.module_result("Domains with records", len(all_records))
        self.display.module_result("Total DNS records", total_records)

        return {"records": all_records}

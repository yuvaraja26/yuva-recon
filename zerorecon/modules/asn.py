"""ASN & Infrastructure Mapping module — ASN lookup and IP range collection."""

from __future__ import annotations

import socket
from typing import Any, Dict, List

from zerorecon.modules.base import BaseModule


class AsnModule(BaseModule):
    """Collect ASN information, CIDR ranges, and related IP ranges."""

    name = "ASN & Infrastructure"
    description = "ASN and IP range mapping"
    output_files = ["asn.txt"]

    def _cymru_lookup(self, ip: str) -> dict | None:
        """Use Team Cymru DNS-based ASN lookup."""
        import dns.resolver

        parts = ip.split(".")
        if len(parts) != 4:
            return None

        reversed_ip = ".".join(reversed(parts))
        query = f"{reversed_ip}.origin.asn.cymru.com"

        try:
            answers = dns.resolver.resolve(query, "TXT", lifetime=self.config.timeout)
            for rdata in answers:
                txt = str(rdata).strip('"')
                # Format: "ASN | CIDR | CC | Registry | Date"
                fields = [f.strip() for f in txt.split("|")]
                if len(fields) >= 3:
                    asn_num = fields[0]
                    cidr = fields[1]
                    country = fields[2]

                    # Get ASN name
                    asn_name = ""
                    try:
                        name_answers = dns.resolver.resolve(
                            f"AS{asn_num}.asn.cymru.com", "TXT",
                            lifetime=self.config.timeout,
                        )
                        for nd in name_answers:
                            name_txt = str(nd).strip('"')
                            name_fields = [f.strip() for f in name_txt.split("|")]
                            if len(name_fields) >= 5:
                                asn_name = name_fields[4]
                    except Exception:
                        pass

                    return {
                        "ip": ip,
                        "asn": f"AS{asn_num}",
                        "cidr": cidr,
                        "country": country,
                        "name": asn_name,
                    }
        except Exception:
            pass
        return None

    def _bgpview_lookup(self, ip: str) -> dict | None:
        """Fallback lookup via BGPView API."""
        try:
            resp = self._safe_request(f"https://api.bgpview.io/ip/{ip}", timeout=15)
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                prefixes = data.get("rir_allocation", {})
                ptr = data.get("ptr_record", "")
                asns = data.get("prefixes", [])
                if asns:
                    first = asns[0]
                    asn_info = first.get("asn", {})
                    return {
                        "ip": ip,
                        "asn": f"AS{asn_info.get('asn', 'N/A')}",
                        "cidr": first.get("prefix", "N/A"),
                        "country": asn_info.get("country_code", "N/A"),
                        "name": asn_info.get("description", "N/A"),
                    }
        except Exception:
            pass
        return None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        # Resolve target to IPs
        self.display.progress_item("Resolving target IP addresses…")
        ips: List[str] = []
        try:
            results = socket.getaddrinfo(target, None, socket.AF_INET, socket.SOCK_STREAM)
            ips = list({r[4][0] for r in results})
        except Exception as e:
            self.display.module_warning(f"Could not resolve {target}: {e}")

        # Also resolve live hosts
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        for url in live_hosts[:20]:  # Limit to avoid excessive lookups
            from urllib.parse import urlparse
            hostname = urlparse(url).hostname
            if hostname:
                try:
                    results = socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)
                    for r in results:
                        ips.append(r[4][0])
                except Exception:
                    pass

        ips = list(set(ips))
        self.display.progress_item(f"Looking up ASN for {len(ips)} IPs…")

        asn_info: List[dict] = []
        seen_asns: set = set()

        for ip in ips:
            info = self._cymru_lookup(ip)
            if not info:
                info = self._bgpview_lookup(ip)
            if info and info["asn"] not in seen_asns:
                asn_info.append(info)
                seen_asns.add(info["asn"])

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        lines.append(f"ASN & Infrastructure Report for {target}")
        lines.append("=" * 60)
        lines.append("")

        for info in asn_info:
            lines.append(f"  IP:      {info['ip']}")
            lines.append(f"  ASN:     {info['asn']}")
            lines.append(f"  CIDR:    {info['cidr']}")
            lines.append(f"  Country: {info['country']}")
            lines.append(f"  Name:    {info['name']}")
            lines.append(f"  {'─' * 40}")

        if not asn_info:
            lines.append("  No ASN information found.")

        self.output.write_text("asn.txt", "\n".join(lines))
        self.display.module_result("ASN records found", len(asn_info))

        return {"asn_info": asn_info}

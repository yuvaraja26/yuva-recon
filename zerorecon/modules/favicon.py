"""Favicon Analysis module — fingerprint and group assets by favicon hash."""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List
from urllib.parse import urlparse

from zerorecon.modules.base import BaseModule

# Known favicon hashes (mmh3) → technology
KNOWN_FAVICONS = {
    -244039063: "Atlassian",
    116323821: "Spring Boot",
    -1022229587: "Laravel",
    1485257654: "WordPress",
    -305179312: "Grafana",
    81586312: "Jenkins",
    -1293291467: "Jira",
    988422585: "GitLab",
    -1003812092: "Confluence",
    -1073467069: "Apache Tomcat",
    1410071222: "phpMyAdmin",
    -1820863080: "Kibana",
    116076699: "SonarQube",
    1279770799: "Plesk",
    -1337087417: "Outlook Web Access",
    2005306507: "cPanel",
}


class FaviconModule(BaseModule):
    """Generate favicon fingerprints and group similar assets."""

    name = "Favicon Analysis"
    description = "Favicon fingerprinting and grouping"
    output_files = ["favicon.txt"]

    def _hash_favicon(self, url: str) -> tuple[str, int | None, bytes | None]:
        """Download favicon and compute its hash."""
        hostname = urlparse(url).hostname or url
        favicon_url = f"{url.rstrip('/')}/favicon.ico"
        try:
            resp = self._safe_request(favicon_url, timeout=self.config.timeout)
            if resp.status_code == 200 and len(resp.content) > 0:
                content = resp.content
                # Try mmh3 first
                try:
                    import mmh3
                    import base64
                    b64 = base64.encodebytes(content)
                    favicon_hash = mmh3.hash(b64)
                except ImportError:
                    # Fallback to md5-based int hash
                    md5 = hashlib.md5(content).hexdigest()
                    favicon_hash = int(md5[:8], 16)
                return hostname, favicon_hash, content
        except Exception:
            pass
        return hostname, None, None

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        if not live_hosts:
            self.display.module_warning("No live hosts for favicon analysis")
            return {"favicons": {}, "identified": {}}

        self.display.progress_item(f"Downloading favicons from {len(live_hosts)} hosts…")

        hash_groups: Dict[int, List[str]] = {}
        identified: Dict[int, str] = {}

        with ThreadPoolExecutor(max_workers=min(self.config.threads, 20)) as pool:
            futures = {pool.submit(self._hash_favicon, url): url for url in live_hosts}
            for future in as_completed(futures):
                hostname, fav_hash, _ = future.result()
                if fav_hash is not None:
                    hash_groups.setdefault(fav_hash, []).append(hostname)
                    if fav_hash in KNOWN_FAVICONS:
                        identified[fav_hash] = KNOWN_FAVICONS[fav_hash]

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        lines.append("Favicon Analysis Report")
        lines.append("=" * 60)
        lines.append("")

        for fav_hash, hosts in sorted(hash_groups.items(), key=lambda x: -len(x[1])):
            tech = identified.get(fav_hash, "Unknown")
            lines.append(f"  Hash: {fav_hash}  ({tech})")
            for host in sorted(hosts):
                lines.append(f"    • {host}")
            lines.append("")

        total = sum(len(h) for h in hash_groups.values())
        self.output.write_text("favicon.txt", "\n".join(lines))
        self.display.module_result("Favicon hashes collected", len(hash_groups))
        if identified:
            self.display.module_result("Known technologies identified", len(identified))

        return {"favicons": hash_groups, "identified": identified}

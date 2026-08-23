"""Cloud Asset Identification module — detect references to cloud services."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

from zerorecon.modules.base import BaseModule

# Cloud service patterns grouped by provider
CLOUD_PATTERNS = {
    "AWS": [
        re.compile(r'[a-z0-9.-]+\.s3[.-](?:us|eu|ap|sa|ca|me|af|cn)?[a-z0-9-]*\.?amazonaws\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.s3\.amazonaws\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.cloudfront\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.elasticbeanstalk\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.elb\.amazonaws\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.execute-api\.[a-z0-9-]+\.amazonaws\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.lambda-url\.[a-z0-9-]+\.on\.aws', re.IGNORECASE),
    ],
    "Azure": [
        re.compile(r'[a-z0-9.-]+\.blob\.core\.windows\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.azurewebsites\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.azure-api\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.azurefd\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.azureedge\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.cloudapp\.azure\.com', re.IGNORECASE),
    ],
    "GCP": [
        re.compile(r'[a-z0-9.-]+\.storage\.googleapis\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.appspot\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.cloudfunctions\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.run\.app', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.firebaseapp\.com', re.IGNORECASE),
    ],
    "CDN / Hosting": [
        re.compile(r'[a-z0-9.-]+\.cloudflare\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.fastly\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.akamaized\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.edgecastcdn\.net', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.stackpathcdn\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.herokuapp\.com', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.netlify\.app', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.vercel\.app', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.pages\.dev', re.IGNORECASE),
        re.compile(r'[a-z0-9.-]+\.workers\.dev', re.IGNORECASE),
    ],
}


class CloudModule(BaseModule):
    """Identify references to AWS, Azure, GCP, CDN, and cloud storage endpoints."""

    name = "Cloud Assets"
    description = "Cloud service and CDN identification"
    output_files = ["cloud-assets.txt"]

    def _scan_text(self, text: str) -> Dict[str, Set[str]]:
        """Scan a text blob for cloud patterns."""
        results: Dict[str, Set[str]] = {}
        for provider, patterns in CLOUD_PATTERNS.items():
            for regex in patterns:
                for match in regex.finditer(text):
                    results.setdefault(provider, set()).add(match.group(0).lower())
        return results

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        # Gather all text data from previous modules
        corpus: List[str] = []

        # Subdomains
        corpus.extend(context.get("subdomains", {}).get("subdomains", []))

        # URLs
        corpus.extend(context.get("urls", {}).get("urls", []))

        # DNS records (flatten values)
        dns_records = context.get("dns", {}).get("records", {})
        for domain, rtypes in dns_records.items():
            for rtype, values in rtypes.items():
                corpus.extend(values)

        # JS endpoints
        corpus.extend(context.get("javascript", {}).get("endpoints", []))

        self.display.progress_item(f"Scanning {len(corpus)} data points for cloud patterns…")

        # Merge all text and scan
        big_text = "\n".join(corpus)
        found = self._scan_text(big_text)

        # Also scan JS file contents directly
        import os
        js_dir = self.output.subdir("javascript")
        if os.path.isdir(js_dir):
            for f in os.listdir(js_dir):
                if f.endswith(".js"):
                    try:
                        with open(os.path.join(js_dir, f), "r", errors="replace") as fh:
                            js_found = self._scan_text(fh.read())
                            for provider, assets in js_found.items():
                                found.setdefault(provider, set()).update(assets)
                    except Exception:
                        continue

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        lines.append("Cloud Asset Identification Report")
        lines.append("=" * 60)
        lines.append("")

        all_assets: List[str] = []
        total = 0

        for provider in ["AWS", "Azure", "GCP", "CDN / Hosting"]:
            assets = found.get(provider, set())
            if assets:
                lines.append(f"  {provider} ({len(assets)})")
                lines.append(f"  {'─' * 40}")
                for asset in sorted(assets):
                    lines.append(f"    • {asset}")
                    all_assets.append(asset)
                lines.append("")
                total += len(assets)

        if total == 0:
            lines.append("  No cloud assets detected.")

        self.output.write_text("cloud-assets.txt", "\n".join(lines))
        self.display.module_result("Cloud assets identified", total)

        return {"cloud_assets": all_assets}

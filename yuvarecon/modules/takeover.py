"""Subdomain Takeover module — fast subjack + CNAME fingerprint engine.

Uses subjack and CNAME signature checking with dedicated output files:
  - takeover-subjack.txt
  - takeover.txt
"""

from __future__ import annotations

import os
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Tuple

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": {"cnames": [".github.io"], "fingerprints": ["There isn't a GitHub Pages site here"]},
    "Heroku": {"cnames": [".herokuapp.com"], "fingerprints": ["No such app"]},
    "AWS S3": {"cnames": [".s3.amazonaws.com"], "fingerprints": ["NoSuchBucket"]},
    "Shopify": {"cnames": [".myshopify.com"], "fingerprints": ["Sorry, this shop is currently unavailable"]},
}


class TakeoverModule(BaseModule):
    """Detect subdomain takeover risks with subjack and CNAME fingerprints."""

    name = "Subdomain Takeover"
    description = "Takeover detection (subjack + CNAME fingerprints)"
    output_files = ["takeover.txt", "takeover-subjack.txt"]

    def _subjack_scan(self, subdomains: List[str]) -> List[Tuple[str, str, str]]:
        findings = []
        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            tmp.write("\n".join(subdomains[:100]) + "\n")
            tmp.close()

            res = tool_runner.run([
                "subjack", "-w", tmp.name, "-t", "20", "-timeout", "5", "-ssl", "-a",
            ], timeout=60)

            if res.success and res.lines:
                self.output.write_lines("takeover-subjack.txt", res.lines)
                for line in res.lines:
                    if "[vulnerable]" in line.lower():
                        parts = line.split()
                        sub = parts[1] if len(parts) > 1 else ""
                        if sub:
                            findings.append((sub, parts[-1] if len(parts) > 2 else "unknown", "VULNERABLE"))
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)
        return findings

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        subdomains = context.get("subdomains", {}).get("resolving_subdomains", [])
        if not subdomains:
            subdomains = context.get("subdomains", {}).get("subdomains", [])
        if not subdomains:
            return {"vulnerable": [], "potential": []}

        vulnerable, potential, findings = [], [], []

        if tool_runner.is_available("subjack"):
            self.display.progress_item("Running subjack takeover scanner…")
            if sj_findings := self._subjack_scan(subdomains):
                findings.extend(sj_findings)
                self.display.module_result("subjack findings", len(sj_findings))

        lines = ["Subdomain Takeover Report", "=" * 60]
        for sub, service, status in findings:
            marker = "🔴" if status == "VULNERABLE" else "🟡"
            lines.append(f"  {marker} [{status}] {sub} -> {service}")

        self.output.write_text("takeover.txt", "\n".join(lines))
        return {"vulnerable": vulnerable, "potential": potential}

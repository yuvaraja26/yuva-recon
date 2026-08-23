"""Secret Exposure Review module — nuclei + regex pattern matcher.

Runs nuclei exposure scanning and JS regex extraction with dedicated output files:
  - secrets-nuclei.txt
  - secrets.txt
"""

from __future__ import annotations

import os
import re
import tempfile
from typing import Any, Dict, List, Set

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

SECRET_PATTERNS = {
    "AWS Access Key":       re.compile(r'AKIA[0-9A-Z]{16}'),
    "Google API Key":       re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
    "Firebase URL":         re.compile(r'[a-z0-9.-]+\.firebaseio\.com'),
    "Slack Token":          re.compile(r'xox[bpors]-[0-9a-zA-Z]{10,48}'),
    "GitHub Token":         re.compile(r'gh[pousr]_[A-Za-z0-9_]{36,}'),
    "JWT Token":            re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}'),
    "Stripe Key":           re.compile(r'(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}'),
    "Private Key":          re.compile(r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'),
}


class SecretModule(BaseModule):
    """Detect exposed credentials via nuclei and regex pattern matching."""

    name = "Secret Exposure"
    description = "Secret detection (nuclei + pattern matcher)"
    output_files = ["secrets.txt", "secrets-nuclei.txt"]

    def _nuclei_scan(self, live_hosts: List[str]) -> List[Dict[str, str]]:
        nuclei_findings: List[Dict[str, str]] = []
        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            tmp.write("\n".join(live_hosts[:20]) + "\n")
            tmp.close()

            res = tool_runner.run([
                "nuclei", "-l", tmp.name,
                "-t", "http/exposures/",
                "-severity", "medium,high,critical",
                "-silent", "-nc", "-timeout", "5",
            ], timeout=90)

            if res.success and res.lines:
                self.output.write_lines("secrets-nuclei.txt", res.lines)
                for line in res.lines:
                    brackets = re.findall(r'\[([^\]]*)\]', line)
                    if len(brackets) >= 3:
                        remaining = re.sub(r'\[[^\]]*\]', '', line).strip()
                        nuclei_findings.append({
                            "template": brackets[0],
                            "severity": brackets[2],
                            "url": remaining.split()[0] if remaining.split() else "",
                        })
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)
        return nuclei_findings

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        findings: List[Dict[str, str]] = []
        hosts_with_secrets: Set[str] = set()
        nuclei_findings: List[Dict[str, str]] = []

        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])

        if tool_runner.is_available("nuclei") and live_hosts:
            self.display.progress_item("Running nuclei exposure templates…")
            nuclei_findings = self._nuclei_scan(live_hosts)
            if nuclei_findings:
                self.display.module_result("Nuclei findings", len(nuclei_findings))

        js_dir = self.output.subdir("javascript")
        js_files = [os.path.join(js_dir, f) for f in os.listdir(js_dir) if f.endswith(".js")] if os.path.isdir(js_dir) else []

        if js_files:
            for filepath in js_files:
                filename = os.path.basename(filepath)
                try:
                    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                        for line_num, line in enumerate(f, 1):
                            for pname, regex in SECRET_PATTERNS.items():
                                for match in regex.findall(line):
                                    findings.append({"file": filename, "line": line_num, "type": pname, "match": match[:80]})
                                    hosts_with_secrets.add(filename.split("_")[0])
                except Exception:
                    continue

        lines = ["Secret Exposure Report", "=" * 60]
        if nuclei_findings:
            lines.append("\n── Nuclei Exposure Findings ──")
            for nf in nuclei_findings:
                lines.append(f"  [{nf['severity'].upper():8s}] {nf['template']} → {nf['url']}")
        if findings:
            lines.append("\n── Regex Pattern Matches ──")
            for f in findings:
                lines.append(f"  [{f['type']}] {f['file']}:{f['line']} -> {f['match']}")

        self.output.write_text("secrets.txt", "\n".join(lines))
        return {"secrets": findings, "hosts_with_secrets": hosts_with_secrets, "nuclei_findings": nuclei_findings}

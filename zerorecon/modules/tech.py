"""Technology Fingerprinting module — fast multi-tool technology detection.

Runs whatweb, wafw00f, and HTTP signature analysis in PARALLEL.
Saves separate per-tool output files:
  - tech-whatweb.txt
  - tech-wafw00f.txt
  - technologies.txt
"""

from __future__ import annotations

import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Set
from urllib.parse import urlparse

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule

HEADER_SIGS = {
    "Server": {
        "nginx": "Nginx", "apache": "Apache", "microsoft-iis": "IIS",
        "cloudflare": "Cloudflare", "litespeed": "LiteSpeed", "openresty": "OpenResty",
    },
    "X-Powered-By": {
        "php": "PHP", "asp.net": "ASP.NET", "express": "Express.js",
        "next.js": "Next.js", "nuxt": "Nuxt.js", "flask": "Flask", "django": "Django",
    },
}

BODY_SIGS = [
    (r"/wp-content/|/wp-includes/", "WordPress"),
    (r"/media/jui/|/administrator/", "Joomla"),
    (r"Drupal\.settings|drupal\.js", "Drupal"),
    (r"__next|_next/static", "Next.js"),
    (r"__nuxt|_nuxt/", "Nuxt.js"),
    (r'ng-version="|ng-app|angular\.js', "Angular"),
    (r"react\.production|reactDOM|__REACT", "React"),
    (r"vue\.js|vue\.min\.js|v-bind:|v-if=", "Vue.js"),
]


class TechModule(BaseModule):
    """Parallel technology & WAF fingerprinting with separate output files."""

    name = "Technology Detection"
    description = "Parallel tech fingerprinting (whatweb + wafw00f + httpx)"
    output_files = ["technologies.txt", "tech-whatweb.txt", "tech-wafw00f.txt"]

    def _run_whatweb(self, live_hosts: List[str]) -> Dict[str, List[str]]:
        if not tool_runner.is_available("whatweb") or not live_hosts:
            return {}
        host_techs: Dict[str, List[str]] = {}
        whatweb_out = []
        for url in live_hosts[:15]:
            res = tool_runner.run(["whatweb", "--no-errors", "-q", "--color=never", url], timeout=15)
            if res.success and res.stdout.strip():
                hostname = urlparse(url).hostname or url
                techs = set()
                whatweb_out.append(res.stdout.strip())
                for match in re.findall(r'\[([^\]]+)\]', res.stdout):
                    if not match.isdigit() and not re.match(r'\d+\.\d+\.\d+\.\d+', match):
                        techs.add(match)
                if techs:
                    host_techs[hostname] = sorted(techs)
        if whatweb_out:
            self.output.write_lines("tech-whatweb.txt", whatweb_out)
        return host_techs

    def _run_wafw00f(self, live_hosts: List[str]) -> Dict[str, str]:
        if not tool_runner.is_available("wafw00f") or not live_hosts:
            return {}
        waf_results: Dict[str, str] = {}
        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            tmp.write("\n".join(live_hosts[:15]) + "\n")
            tmp.close()

            res = tool_runner.run(["wafw00f", "-i", tmp.name, "-o", "-"], timeout=45)
            if res.success and res.lines:
                self.output.write_lines("tech-wafw00f.txt", res.lines)
                for line in res.lines:
                    for url in live_hosts[:15]:
                        hostname = urlparse(url).hostname or ""
                        if hostname in line:
                            if match := re.search(r'behind\s+(.+?)(?:\s+WAF|\s*$)', line, re.IGNORECASE):
                                waf_results[hostname] = match.group(1).strip()
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)
        return waf_results

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        if not live_hosts:
            return {"technologies": [], "host_techs": {}, "waf_info": {}}

        host_techs: Dict[str, Set[str]] = {}
        all_techs: Set[str] = set()
        waf_info: Dict[str, str] = {}

        # ── 1. Pre-populate httpx tech ────────────────────────────────────
        for url, details in context.get("live_hosts", {}).get("host_details", {}).items():
            if techs := details.get("tech", []):
                hostname = urlparse(url).hostname or url
                host_techs.setdefault(hostname, set()).update(techs)
                all_techs.update(techs)

        # ── 2. Run whatweb and wafw00f in parallel ────────────────────────
        self.display.progress_item("Running whatweb and wafw00f in parallel…")
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_ww = pool.submit(self._run_whatweb, live_hosts)
            f_waf = pool.submit(self._run_wafw00f, live_hosts)

            if ww_res := f_ww.result():
                for host, techs in ww_res.items():
                    host_techs.setdefault(host, set()).update(techs)
                    all_techs.update(techs)
                self.display.module_result("whatweb technologies", sum(len(v) for v in ww_res.values()))

            if waf_res := f_waf.result():
                waf_info = waf_res
                for host, waf in waf_info.items():
                    host_techs.setdefault(host, set()).add(f"WAF:{waf}")
                    all_techs.add(f"WAF:{waf}")
                self.display.module_result("WAFs detected", len(waf_info))

        lines: List[str] = []
        lines.append("Technology Fingerprinting Report")
        lines.append("=" * 60)

        final_host_techs = {}
        for host in sorted(host_techs.keys()):
            techs = sorted(host_techs[host])
            final_host_techs[host] = techs
            lines.append(f"\n  {host}")
            for tech in techs:
                lines.append(f"    • {tech}")

        self.output.write_text("technologies.txt", "\n".join(lines))
        self.display.module_result("Unique technologies", len(all_techs))

        return {"technologies": sorted(all_techs), "host_techs": final_host_techs, "waf_info": waf_info}

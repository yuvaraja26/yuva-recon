"""Parameter Collection module — extract and group URL parameters."""

from __future__ import annotations

from typing import Any, Dict, List, Set
from urllib.parse import urlparse, parse_qs

from zerorecon.modules.base import BaseModule


class ParamModule(BaseModule):
    """Identify URLs containing parameters and group them for review."""

    name = "Parameter Collection"
    description = "URL parameter extraction and grouping"
    output_files = ["params.txt"]

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        all_urls = context.get("urls", {}).get("urls", [])
        if not all_urls:
            self.display.module_warning("No URLs available for parameter extraction")
            return {"params": [], "unique_params": []}

        self.display.progress_item(f"Analyzing {len(all_urls)} URLs for parameters…")

        parameterized: List[str] = []
        unique_params: Set[str] = set()
        param_by_host: Dict[str, Dict[str, Set[str]]] = {}  # host → {param → set of URLs}

        for url in all_urls:
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            if qs:
                parameterized.append(url)
                host = parsed.hostname or ""
                for param_name in qs:
                    unique_params.add(param_name)
                    param_by_host.setdefault(host, {}).setdefault(param_name, set()).add(url)

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        lines.append("Parameter Collection Report")
        lines.append("=" * 60)
        lines.append("")

        # Parameterized URLs
        lines.append(f"Parameterized URLs ({len(parameterized)})")
        lines.append("─" * 40)
        for url in sorted(parameterized)[:500]:  # Cap output
            parsed = urlparse(url)
            params = list(parse_qs(parsed.query).keys())
            lines.append(f"  {url}")
            lines.append(f"    Params: {', '.join(params)}")
        lines.append("")

        # Parameter summary by name
        lines.append(f"Unique Parameters ({len(unique_params)})")
        lines.append("─" * 40)

        # Count total occurrences of each param across all hosts
        param_counts: Dict[str, int] = {}
        for host, params in param_by_host.items():
            for param, url_set in params.items():
                param_counts[param] = param_counts.get(param, 0) + len(url_set)

        for param, count in sorted(param_counts.items(), key=lambda x: -x[1]):
            hosts_with = [h for h, ps in param_by_host.items() if param in ps]
            lines.append(f"  {param}  ({count} URLs, {len(hosts_with)} hosts)")

        self.output.write_text("params.txt", "\n".join(lines))
        self.display.module_result("Parameterized URLs", len(parameterized))
        self.display.module_result("Unique parameter names", len(unique_params))

        return {"params": parameterized, "unique_params": sorted(unique_params)}

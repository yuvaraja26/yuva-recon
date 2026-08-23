"""Asset prioritization engine — scores and ranks discovered assets."""

from __future__ import annotations

from typing import Any, Dict, List

from zerorecon.core.config import ScanConfig
from zerorecon.core.display import Display
from zerorecon.core.output import OutputManager


# ── Scoring weights ───────────────────────────────────────────────────────────

SCORE_ADMIN_PANEL    = 40
SCORE_API_ENDPOINT   = 30
SCORE_OPEN_PORTS     = 5   # per open port
SCORE_CLOUD_ASSET    = 15
SCORE_HIGH_VALUE_TECH = 20
SCORE_SECRET_FOUND   = 50
SCORE_TAKEOVER_RISK  = 60
SCORE_NEW_ASSET      = 10
SCORE_LIVE_HOST      = 5
SCORE_JS_ENDPOINTS   = 10
SCORE_MISSING_HEADER = 5


def _rank(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


class Prioritizer:
    """Calculate a priority score for each discovered asset."""

    def __init__(self, config: ScanConfig, display: Display, output: OutputManager):
        self.config = config
        self.display = display
        self.output = output

    def run(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Score all live hosts and write ``priority-assets.txt``."""
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        if not live_hosts:
            return {"assets": [], "critical_count": 0}

        admin_panels   = set(context.get("admin", {}).get("admin_panels", []))
        secret_hosts   = set(context.get("secrets", {}).get("hosts_with_secrets", []))
        takeover_subs  = set(context.get("takeover", {}).get("vulnerable", []))
        cloud_assets   = set(context.get("cloud", {}).get("cloud_assets", []))
        port_map       = context.get("ports", {}).get("host_ports", {})
        tech_hosts     = context.get("tech", {}).get("host_techs", {})
        header_issues  = context.get("headers", {}).get("hosts_missing_headers", {})
        js_endpoints   = context.get("javascript", {}).get("hosts_with_endpoints", set())
        new_assets     = set(context.get("historical", {}).get("new_assets", []))
        url_map        = context.get("urls", {}).get("host_url_count", {})

        HIGH_VALUE_TECHS = {
            "WordPress", "Joomla", "Drupal", "Jenkins", "Grafana",
            "Elasticsearch", "Kibana", "Tomcat", "PHP", "Laravel",
            "Spring", "Django", "Node.js", "Express",
        }

        scored: List[dict] = []

        for host in live_hosts:
            score = SCORE_LIVE_HOST
            reasons: List[str] = []

            # Admin panel
            if host in admin_panels:
                score += SCORE_ADMIN_PANEL
                reasons.append("admin-panel")

            # API-style URLs
            url_count = url_map.get(host, 0)
            if url_count > 50:
                score += SCORE_API_ENDPOINT
                reasons.append(f"large-surface({url_count} urls)")

            # Open ports
            ports = port_map.get(host, [])
            if ports:
                score += SCORE_OPEN_PORTS * min(len(ports), 10)
                reasons.append(f"{len(ports)}-open-ports")

            # Cloud
            if host in cloud_assets:
                score += SCORE_CLOUD_ASSET
                reasons.append("cloud-asset")

            # Technologies
            techs = tech_hosts.get(host, [])
            for t in techs:
                if t in HIGH_VALUE_TECHS:
                    score += SCORE_HIGH_VALUE_TECH
                    reasons.append(f"tech:{t}")

            # Secrets
            if host in secret_hosts:
                score += SCORE_SECRET_FOUND
                reasons.append("secret-exposure")

            # Takeover
            if host in takeover_subs:
                score += SCORE_TAKEOVER_RISK
                reasons.append("takeover-risk")

            # New asset
            if host in new_assets:
                score += SCORE_NEW_ASSET
                reasons.append("new-asset")

            # JS endpoints
            if host in js_endpoints:
                score += SCORE_JS_ENDPOINTS
                reasons.append("js-endpoints")

            # Missing security headers
            missing = header_issues.get(host, 0)
            if missing:
                score += SCORE_MISSING_HEADER * min(missing, 5)
                reasons.append(f"missing-{missing}-headers")

            rank = _rank(score)
            scored.append({
                "host": host,
                "score": score,
                "rank": rank,
                "reasons": reasons,
            })

        # Sort by score descending
        scored.sort(key=lambda x: x["score"], reverse=True)

        # Write output
        lines = []
        for entry in scored:
            reasons_str = ", ".join(entry["reasons"]) if entry["reasons"] else "baseline"
            lines.append(f"[{entry['rank']:8s}] (score:{entry['score']:3d})  {entry['host']}  — {reasons_str}")

        self.output.write_lines("priority-assets.txt", lines)

        critical_count = sum(1 for e in scored if e["rank"] == "CRITICAL")
        high_count = sum(1 for e in scored if e["rank"] == "HIGH")

        self.display.module_start("Prioritizer", "Asset scoring and ranking")
        self.display.module_result("Priority assets scored", len(scored))
        if critical_count:
            self.display.module_result(f"CRITICAL assets", critical_count)
        if high_count:
            self.display.module_result(f"HIGH assets", high_count)
        self.display.module_done("prioritizer")

        return {
            "assets": scored,
            "critical_count": critical_count,
            "high_count": high_count,
        }

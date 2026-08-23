"""Historical Tracking module — compare current and previous recon results."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Set

from zerorecon.modules.base import BaseModule


class HistoricalModule(BaseModule):
    """Compare current scan results with previous runs to detect changes."""

    name = "Historical Tracking"
    description = "Compare current and previous scan results"
    output_files = ["changes.txt"]

    def _load_previous(self, filename: str) -> Set[str]:
        """Load a set of lines from a previous-run file."""
        path = self.output.file(filename)
        if os.path.exists(path):
            with open(path, "r") as f:
                return {line.strip() for line in f if line.strip()}
        return set()

    def _save_current(self, filename: str, items: set | list) -> None:
        """Save current data for future comparison."""
        path = self.output.file(filename)
        with open(path, "w") as f:
            for item in sorted(items):
                f.write(item + "\n")

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        # Current data
        current_subs = set(context.get("subdomains", {}).get("subdomains", []))
        current_live = set(context.get("live_hosts", {}).get("live_hosts", []))
        current_techs = set(context.get("tech", {}).get("technologies", []))

        # Previous data
        prev_subs = self._load_previous(".previous_subdomains.txt")
        prev_live = self._load_previous(".previous_live.txt")
        prev_techs = self._load_previous(".previous_tech.txt")

        has_previous = bool(prev_subs or prev_live or prev_techs)

        # Compute diffs
        new_subs = current_subs - prev_subs
        removed_subs = prev_subs - current_subs
        new_live = current_live - prev_live
        removed_live = prev_live - current_live
        new_techs = current_techs - prev_techs
        removed_techs = prev_techs - current_techs

        # ── Format output ────────────────────────────────────────────────
        lines: List[str] = []
        lines.append("Historical Tracking Report")
        lines.append("=" * 60)
        lines.append("")

        if not has_previous:
            lines.append("  ℹ  First scan — no previous data to compare.")
            lines.append("     Future scans will show changes relative to this baseline.")
        else:
            # Subdomains
            lines.append("  SUBDOMAINS")
            lines.append("  " + "─" * 40)
            if new_subs:
                for s in sorted(new_subs):
                    lines.append(f"    [+] {s}")
            if removed_subs:
                for s in sorted(removed_subs):
                    lines.append(f"    [-] {s}")
            if not new_subs and not removed_subs:
                lines.append("    [=] No changes")
            lines.append("")

            # Live hosts
            lines.append("  LIVE HOSTS")
            lines.append("  " + "─" * 40)
            if new_live:
                for s in sorted(new_live):
                    lines.append(f"    [+] {s}")
            if removed_live:
                for s in sorted(removed_live):
                    lines.append(f"    [-] {s}")
            if not new_live and not removed_live:
                lines.append("    [=] No changes")
            lines.append("")

            # Technologies
            lines.append("  TECHNOLOGIES")
            lines.append("  " + "─" * 40)
            if new_techs:
                for s in sorted(new_techs):
                    lines.append(f"    [+] {s}")
            if removed_techs:
                for s in sorted(removed_techs):
                    lines.append(f"    [-] {s}")
            if not new_techs and not removed_techs:
                lines.append("    [=] No changes")
            lines.append("")

            # Summary
            total_changes = len(new_subs) + len(removed_subs) + len(new_live) + len(removed_live) + len(new_techs) + len(removed_techs)
            lines.append(f"  Total changes: {total_changes}")

        self.output.write_text("changes.txt", "\n".join(lines))

        # Save current state for next comparison
        self._save_current(".previous_subdomains.txt", current_subs)
        self._save_current(".previous_live.txt", current_live)
        self._save_current(".previous_tech.txt", current_techs)

        all_new = list(new_subs | new_live)
        changes_count = len(new_subs) + len(removed_subs) + len(new_live) + len(removed_live)

        if has_previous:
            self.display.module_result("New assets", len(new_subs) + len(new_live))
            self.display.module_result("Removed assets", len(removed_subs) + len(removed_live))
        else:
            self.display.module_result("Baseline established for future comparison")

        return {
            "new_assets": all_new,
            "removed_assets": list(removed_subs | removed_live),
            "changes_count": changes_count,
        }

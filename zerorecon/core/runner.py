"""Module runner — orchestrates module loading and execution."""

from __future__ import annotations

import traceback
from typing import Any, Dict

from zerorecon.core.config import ScanConfig
from zerorecon.core.display import Display
from zerorecon.core.output import OutputManager
from zerorecon.core.resume import ResumeState
from zerorecon.core.toolrunner import tool_runner
from zerorecon.engine.prioritizer import Prioritizer


# External tools that enhance scanning when available
EXTERNAL_TOOLS = [
    ("subfinder",     "Subdomain enumeration"),
    ("amass",         "Subdomain enumeration"),
    ("assetfinder",   "Subdomain discovery"),
    ("findomain",     "Subdomain discovery"),
    ("dnsx",          "DNS resolution/validation"),
    ("httpx",         "Live host probing"),
    ("nmap",          "Port/service scanning"),
    ("masscan",       "Fast port scanning"),
    ("katana",        "Active URL crawling"),
    ("gospider",      "Web spidering"),
    ("hakrawler",     "Endpoint crawling"),
    ("gau",           "Passive URL collection"),
    ("waybackurls",   "Wayback URL collection"),
    ("nuclei",        "Exposure scanning"),
    ("whatweb",       "Technology fingerprinting"),
    ("wafw00f",       "WAF detection"),
    ("gobuster",      "Directory brute-forcing"),
    ("ffuf",          "Directory fuzzing"),
    ("subjack",       "Subdomain takeover"),
    ("gowitness",     "Screenshot capture"),
]


class Runner:
    """Load, order, and execute recon modules."""

    def __init__(self, config: ScanConfig, display: Display, output: OutputManager):
        self.config = config
        self.display = display
        self.output = output
        self.resume = ResumeState(output.path)
        self.context: Dict[str, Any] = {}

    def _show_tool_status(self) -> None:
        """Display which external tools are available."""
        from zerorecon.core.display import Colors
        c = Colors

        self.display._write(f" {c.BOLD}{c.CYAN}Tools   :{c.RESET}")
        available = []
        missing = []
        for tool_name, desc in EXTERNAL_TOOLS:
            if tool_runner.is_available(tool_name):
                available.append(tool_name)
            else:
                missing.append(tool_name)

        if available:
            tool_str = ", ".join(f"{c.GREEN}{t}{c.RESET}" for t in available)
            self.display._write(f"   {c.GREEN}✓{c.RESET} {tool_str}")
        if missing:
            tool_str = ", ".join(f"{c.DIM}{t}{c.RESET}" for t in missing)
            self.display._write(f"   {c.DIM}✗ {tool_str} (not installed — Python fallback){c.RESET}")

    def run(self) -> Dict[str, Any]:
        """Run all requested modules in dependency order."""
        from zerorecon.modules import MODULE_REGISTRY

        requested = self.config.get_modules()
        modules_to_run = [
            (name, MODULE_REGISTRY[name])
            for name in MODULE_REGISTRY
            if name in requested
        ]

        self.display.target_info(
            self.config.target,
            [n for n, _ in modules_to_run],
            self.config.threads,
        )
        self._show_tool_status()
        self.display._write("")  # Blank line after tool status

        for name, module_cls in modules_to_run:
            # Resume support — skip already-completed modules
            if self.config.resume and self.resume.is_completed(name):
                self.display.module_skip(name)
                continue

            mod = module_cls(self.config, self.display, self.output)
            self.display.module_start(mod.name, mod.description)

            try:
                result = mod.run(self.config.target, self.context)
                self.context[name] = result or {}
                self.display.module_done(name)
                self.resume.mark_completed(name)
            except KeyboardInterrupt:
                self.display.error("Scan interrupted by user.")
                break
            except Exception as exc:
                self.display.module_error(f"{name}: {exc}")
                traceback.print_exc()
                self.context[name] = {"error": str(exc)}
                self.display.module_done(name)
                self.resume.mark_completed(name)

        # ── Asset Prioritization ──────────────────────────────────────────
        try:
            prioritizer = Prioritizer(self.config, self.display, self.output)
            priority_results = prioritizer.run(self.context)
            self.context["priority"] = priority_results
        except Exception as exc:
            self.display.module_error(f"Prioritizer: {exc}")
            self.context["priority"] = {}

        # ── Final summary ─────────────────────────────────────────────────
        self.display.separator()
        self.display.summary(self.context, self.output.path)

        return self.context

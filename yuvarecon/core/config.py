"""Scan configuration."""

from dataclasses import dataclass, field
from typing import List
import time


ALL_MODULES = [
    "subdomains", "live_hosts", "dns", "asn", "ports", "tech",
    "urls", "params", "javascript", "secrets", "headers", "cloud",
    "favicon", "takeover", "admin", "screenshots", "historical",
]


@dataclass
class ScanConfig:
    """Configuration for a recon scan."""

    target: str
    modules: List[str] = field(default_factory=list)
    full_scan: bool = False
    threads: int = 50
    timeout: int = 10
    output_dir: str = "results"
    resume: bool = False
    timestamp: str = field(default_factory=lambda: time.strftime("%Y%m%d_%H%M%S"))
    wordlist: str = ""
    ports_top: int = 1000
    rate_limit: float = 0.0
    user_agent: str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

    def get_modules(self) -> List[str]:
        """Return the list of modules to run."""
        if self.full_scan or not self.modules:
            return list(ALL_MODULES)
        return [m.strip() for m in self.modules if m.strip() in ALL_MODULES]

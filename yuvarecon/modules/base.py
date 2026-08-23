"""Base module class — all recon modules inherit from this."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List

from zerorecon.core.config import ScanConfig
from zerorecon.core.display import Display
from zerorecon.core.output import OutputManager


class BaseModule(ABC):
    """Abstract base class for a Zero Recon module.

    Subclasses must set ``name``, ``description``, and implement ``run()``.
    """

    name: str = ""
    description: str = ""
    output_files: List[str] = []

    def __init__(self, config: ScanConfig, display: Display, output: OutputManager):
        self.config = config
        self.display = display
        self.output = output

    @abstractmethod
    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """Execute the module.

        Args:
            target:  The root target domain (e.g. ``example.com``).
            context: Dictionary of results from previously executed modules.
                     Keys are module names, values are the dicts returned by
                     each module's ``run()`` method.

        Returns:
            A dictionary of results produced by this module.  This dict is
            merged into *context* for downstream modules to consume.
        """
        ...

    # ── Convenience helpers available to all modules ──────────────────────

    def _safe_request(self, url: str, **kwargs):
        """Perform an HTTP GET with the configured timeout and user-agent."""
        import requests
        headers = kwargs.pop("headers", {})
        headers.setdefault("User-Agent", self.config.user_agent)
        kwargs.setdefault("timeout", self.config.timeout)
        kwargs.setdefault("verify", False)
        return requests.get(url, headers=headers, **kwargs)

    def _safe_head(self, url: str, **kwargs):
        """Perform an HTTP HEAD request."""
        import requests
        headers = kwargs.pop("headers", {})
        headers.setdefault("User-Agent", self.config.user_agent)
        kwargs.setdefault("timeout", self.config.timeout)
        kwargs.setdefault("verify", False)
        return requests.head(url, headers=headers, **kwargs)

    def _rate_limit(self) -> None:
        """Sleep if a rate limit is configured."""
        if self.config.rate_limit > 0:
            time.sleep(self.config.rate_limit)

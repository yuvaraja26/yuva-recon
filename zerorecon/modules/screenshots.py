"""Screenshot Collection module — gowitness + playwright + selenium.

Uses gowitness (fast Go-based screenshotter) when available, with
fallback to Playwright or Selenium for headless browser capture.
"""

from __future__ import annotations

import os
import re
import tempfile
from typing import Any, Dict, List

from zerorecon.core.toolrunner import tool_runner
from zerorecon.modules.base import BaseModule


def _sanitize_filename(url: str) -> str:
    """Convert a URL to a safe filename."""
    name = re.sub(r"https?://", "", url)
    name = re.sub(r"[^a-zA-Z0-9.-]", "_", name)
    return name[:100] + ".png"


class ScreenshotModule(BaseModule):
    """Capture screenshots of discovered web assets."""

    name = "Screenshots"
    description = "Screenshot capture (gowitness + playwright + selenium)"
    output_files = ["screenshots/"]

    def _capture_gowitness(self, live_hosts: List[str], out_dir: str) -> tuple[list, list]:
        """Capture screenshots using gowitness (fast, Go-based)."""
        captured: List[str] = []
        skipped: List[str] = []

        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(
                mode="w", suffix=".txt", delete=False,
            )
            tmp.write("\n".join(live_hosts) + "\n")
            tmp.close()

            result = tool_runner.run(
                [
                    "gowitness", "file",
                    "-f", tmp.name,
                    "--screenshot-path", out_dir,
                    "--threads", str(min(self.config.threads, 10)),
                    "--timeout", str(self.config.timeout),
                    "--disable-logging",
                ],
                timeout=300,
            )

            if result.success or os.listdir(out_dir):
                # gowitness saves screenshots in the output dir
                for f in os.listdir(out_dir):
                    if f.endswith(".png"):
                        captured.append(os.path.join(out_dir, f))
                skipped_set = set(live_hosts) - {
                    h for h in live_hosts
                    if any(
                        re.sub(r"https?://", "", h).replace("/", "-") in f
                        for f in os.listdir(out_dir)
                    )
                }
                skipped = list(skipped_set)
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)

        return captured, skipped

    def _capture_playwright(self, live_hosts: List[str], out_dir: str) -> tuple[list, list]:
        """Capture screenshots using Playwright."""
        from playwright.sync_api import sync_playwright

        captured: List[str] = []
        skipped: List[str] = []

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1920, "height": 1080})
            page.set_default_timeout(15_000)

            for url in live_hosts:
                filename = _sanitize_filename(url)
                filepath = os.path.join(out_dir, filename)
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=15_000)
                    page.wait_for_timeout(2000)
                    page.screenshot(path=filepath, full_page=False)
                    captured.append(filepath)
                except Exception:
                    skipped.append(url)

            browser.close()

        return captured, skipped

    def _capture_selenium(self, live_hosts: List[str], out_dir: str) -> tuple[list, list]:
        """Capture screenshots using Selenium + headless Chrome."""
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options

        captured: List[str] = []
        skipped: List[str] = []

        opts = Options()
        opts.add_argument("--headless")
        opts.add_argument("--no-sandbox")
        opts.add_argument("--disable-dev-shm-usage")
        opts.add_argument("--window-size=1920,1080")

        try:
            driver = webdriver.Chrome(options=opts)
        except Exception:
            return captured, live_hosts

        driver.set_page_load_timeout(15)

        for url in live_hosts:
            filename = _sanitize_filename(url)
            filepath = os.path.join(out_dir, filename)
            try:
                driver.get(url)
                import time; time.sleep(2)
                driver.save_screenshot(filepath)
                captured.append(filepath)
            except Exception:
                skipped.append(url)

        driver.quit()
        return captured, skipped

    def run(self, target: str, context: Dict[str, Any]) -> Dict[str, Any]:
        live_hosts = context.get("live_hosts", {}).get("live_hosts", [])
        if not live_hosts:
            self.display.module_warning("No live hosts for screenshots")
            return {"screenshots": [], "skipped": []}

        out_dir = self.output.subdir("screenshots")
        self.display.progress_item(f"Capturing screenshots for {len(live_hosts)} hosts…")

        captured: List[str] = []
        skipped: List[str] = []

        # Try gowitness first (fastest), then Playwright, then Selenium
        if tool_runner.is_available("gowitness"):
            self.display.progress_item("Using gowitness for fast screenshotting…")
            captured, skipped = self._capture_gowitness(live_hosts, out_dir)
            self.display.module_result("Screenshots captured (gowitness)", len(captured))
        else:
            try:
                import playwright
                self.display.progress_item("Using Playwright for screenshots…")
                captured, skipped = self._capture_playwright(live_hosts, out_dir)
                self.display.module_result("Screenshots captured (Playwright)", len(captured))
            except ImportError:
                try:
                    import selenium
                    self.display.progress_item("Using Selenium for screenshots…")
                    captured, skipped = self._capture_selenium(live_hosts, out_dir)
                    self.display.module_result("Screenshots captured (Selenium)", len(captured))
                except ImportError:
                    self.display.module_warning(
                        "No screenshot engine available. Install one of:\n"
                        "           gowitness (apt install gowitness)\n"
                        "           pip install playwright && playwright install chromium\n"
                        "           pip install selenium  (requires chromedriver)"
                    )
                    skipped = list(live_hosts)

        # Write index file
        if captured:
            index_lines = [os.path.basename(p) for p in captured]
            index_path = os.path.join(out_dir, "index.txt")
            with open(index_path, "w") as f:
                f.write("\n".join(index_lines) + "\n")

        if skipped:
            self.display.module_warning(f"Skipped {len(skipped)} hosts")

        return {"screenshots": captured, "skipped": skipped}

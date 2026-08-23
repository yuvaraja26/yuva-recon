"""Terminal display utilities — banner, colors, progress, tables."""

import sys
import time
import threading


# ── ANSI Color Codes ──────────────────────────────────────────────────────────

class Colors:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BG_RED  = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_BLUE = "\033[44m"


BANNER = r"""
{cyan}{bold}
██╗   ██╗██╗   ██╗██╗   ██╗ █████╗ 
╚██╗ ██╔╝██║   ██║██║   ██║██╔══██╗
 ╚████╔╝ ██║   ██║██║   ██║███████║
  ╚██╔╝  ██║   ██║╚██╗ ██╔╝██╔══██║
   ██║   ╚██████╔╝ ╚████╔╝ ██║  ██║
   ╚═╝    ╚═════╝   ╚═══╝  ╚═╝  ╚═╝
{reset}
 {bold}{white}Y  U  V  A   R  E  C  O  N{reset}
 {dim}One Command. Complete Recon.{reset}
 {dim}─────────────────────────────────────{reset}
""".format(
    cyan=Colors.CYAN,
    bold=Colors.BOLD,
    reset=Colors.RESET,
    white=Colors.WHITE,
    dim=Colors.DIM,
)


class Display:
    """Thread-safe terminal display manager."""

    def __init__(self):
        self._lock = threading.Lock()
        self._start_time = time.time()
        self._current_module = ""
        self._total_modules = 0
        self._completed_modules = 0
        self._total_assets = 0

    # ── Helpers ───────────────────────────────────────────────────────────

    def _write(self, msg: str) -> None:
        with self._lock:
            sys.stdout.write(msg + "\n")
            sys.stdout.flush()

    @staticmethod
    def _elapsed(start: float) -> str:
        secs = int(time.time() - start)
        m, s = divmod(secs, 60)
        h, m = divmod(m, 60)
        if h:
            return f"{h}h {m}m {s}s"
        if m:
            return f"{m}m {s}s"
        return f"{s}s"

    # ── Public API ────────────────────────────────────────────────────────

    def banner(self) -> None:
        self._write(BANNER)

    def target_info(self, target: str, modules: list, threads: int) -> None:
        c = Colors
        self._write(f" {c.BOLD}{c.CYAN}Target  :{c.RESET} {target}")
        self._write(f" {c.BOLD}{c.CYAN}Modules :{c.RESET} {len(modules)}")
        self._write(f" {c.BOLD}{c.CYAN}Threads :{c.RESET} {threads}")
        self._write(f" {c.DIM}─────────────────────────────────────{c.RESET}\n")
        self._total_modules = len(modules)

    def module_start(self, name: str, description: str) -> None:
        c = Colors
        self._current_module = name
        pct = int((self._completed_modules / max(self._total_modules, 1)) * 100)
        bar_len = 20
        filled = int(bar_len * self._completed_modules / max(self._total_modules, 1))
        bar = f"{'█' * filled}{'░' * (bar_len - filled)}"
        self._write(
            f" {c.BOLD}{c.BLUE}▶{c.RESET} "
            f"{c.BOLD}{name}{c.RESET} — {c.DIM}{description}{c.RESET}  "
            f"{c.CYAN}[{bar}] {pct}%{c.RESET}"
        )

    def module_result(self, msg: str, count: int | None = None) -> None:
        c = Colors
        extra = f" {c.BOLD}{c.GREEN}({count}){c.RESET}" if count is not None else ""
        self._write(f"   {c.GREEN}✓{c.RESET} {msg}{extra}")

    def module_warning(self, msg: str) -> None:
        c = Colors
        self._write(f"   {c.YELLOW}⚠{c.RESET} {msg}")

    def module_error(self, msg: str) -> None:
        c = Colors
        self._write(f"   {c.RED}✗{c.RESET} {msg}")

    def module_done(self, name: str) -> None:
        self._completed_modules += 1

    def module_skip(self, name: str) -> None:
        c = Colors
        self._completed_modules += 1
        self._write(f" {c.DIM}⏭  {name} (skipped — already completed){c.RESET}")

    def progress_item(self, msg: str) -> None:
        c = Colors
        self._write(f"   {c.DIM}  → {msg}{c.RESET}")

    def info(self, msg: str) -> None:
        c = Colors
        self._write(f" {c.CYAN}ℹ{c.RESET}  {msg}")

    def success(self, msg: str) -> None:
        c = Colors
        self._write(f" {c.GREEN}✓{c.RESET}  {msg}")

    def error(self, msg: str) -> None:
        c = Colors
        self._write(f" {c.RED}✗{c.RESET}  {msg}")

    def separator(self) -> None:
        c = Colors
        self._write(f"\n {c.DIM}{'─' * 50}{c.RESET}\n")

    # ── Summary ───────────────────────────────────────────────────────────

    def summary(self, results: dict, output_path: str) -> None:
        c = Colors
        elapsed = self._elapsed(self._start_time)

        subdomains   = len(results.get("subdomains", {}).get("subdomains", []))
        live         = len(results.get("live_hosts", {}).get("live_hosts", []))
        services     = results.get("ports", {}).get("service_count", 0)
        techs        = len(results.get("tech", {}).get("technologies", []))
        cloud_assets = len(results.get("cloud", {}).get("cloud_assets", []))
        urls_found   = len(results.get("urls", {}).get("urls", []))
        priority     = results.get("priority", {}).get("critical_count", 0)

        total_assets = subdomains + live + urls_found

        self._write(f"\n {c.DIM}{'═' * 50}{c.RESET}")
        self._write(f" {c.BOLD}{c.CYAN}  SCAN COMPLETE{c.RESET}")
        self._write(f" {c.DIM}{'═' * 50}{c.RESET}\n")

        rows = [
            ("Subdomains",        str(subdomains)),
            ("Live Hosts",        str(live)),
            ("Services",          str(services)),
            ("Technologies",      str(techs)),
            ("Cloud Assets",      str(cloud_assets)),
            ("URLs Collected",    str(urls_found)),
            ("Priority (Crit.)",  str(priority)),
            ("Total Assets",      str(total_assets)),
            ("Duration",          elapsed),
        ]

        for label, value in rows:
            self._write(
                f"   {c.WHITE}{label:<20}{c.RESET}"
                f" {c.BOLD}{c.GREEN}{value}{c.RESET}"
            )

        self._write(f"\n {c.DIM}Results → {c.RESET}{c.BOLD}{output_path}{c.RESET}\n")

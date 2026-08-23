"""Command-line interface for Zero Recon."""

import argparse
import sys

from zerorecon import __version__
from zerorecon.core.config import ScanConfig, ALL_MODULES


def parse_args(argv=None) -> ScanConfig:
    """Parse CLI arguments and return a ScanConfig."""

    parser = argparse.ArgumentParser(
        prog="zerorecon",
        description="Zero Recon — One Command. Complete Recon.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-d", "--domain",
        required=True,
        help="Target domain (e.g. target.com)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        default=False,
        help="Run all recon modules",
    )
    parser.add_argument(
        "--modules",
        type=str,
        default="",
        help=f"Comma-separated list of modules to run: {', '.join(ALL_MODULES)}",
    )
    parser.add_argument(
        "-t", "--threads",
        type=int,
        default=50,
        help="Number of concurrent threads (default: 50)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP/connection timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default="results",
        help="Base output directory (default: results)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        default=False,
        help="Resume a previous scan (skip completed modules)",
    )
    parser.add_argument(
        "-w", "--wordlist",
        type=str,
        default="",
        help="Custom wordlist for subdomain brute-forcing",
    )
    parser.add_argument(
        "--ports-top",
        type=int,
        default=1000,
        help="Number of top ports to scan (default: 1000)",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=0.0,
        help="Delay between requests in seconds (default: 0)",
    )
    parser.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    args = parser.parse_args(argv)

    modules = [m.strip() for m in args.modules.split(",") if m.strip()] if args.modules else []

    # Validate module names
    invalid = [m for m in modules if m not in ALL_MODULES]
    if invalid:
        parser.error(f"Unknown module(s): {', '.join(invalid)}\nAvailable: {', '.join(ALL_MODULES)}")

    return ScanConfig(
        target=args.domain.strip().lower(),
        modules=modules,
        full_scan=args.full,
        threads=args.threads,
        timeout=args.timeout,
        output_dir=args.output,
        resume=args.resume,
        wordlist=args.wordlist,
        ports_top=args.ports_top,
        rate_limit=args.rate_limit,
    )

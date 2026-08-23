"""Entry point for ``python -m zerorecon`` and the ``zerorecon`` console script."""

import sys
import warnings

# Suppress noisy SSL / urllib3 warnings during recon
warnings.filterwarnings("ignore", message="Unverified HTTPS request")
warnings.filterwarnings("ignore", category=DeprecationWarning)

from zerorecon.cli import parse_args
from zerorecon.core.display import Display
from zerorecon.core.output import OutputManager
from zerorecon.core.runner import Runner


def main() -> None:
    display = Display()
    display.banner()

    try:
        config = parse_args()
    except SystemExit:
        return

    output = OutputManager(config.output_dir, config.target)
    runner = Runner(config, display, output)

    try:
        runner.run()
    except KeyboardInterrupt:
        display.error("\nScan aborted by user.  Partial results saved.")
        sys.exit(130)


if __name__ == "__main__":
    main()

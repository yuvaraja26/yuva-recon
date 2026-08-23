"""Output directory management."""

import os
import json
from datetime import datetime


class OutputManager:
    """Create and manage the output directory tree for a scan."""

    def __init__(self, base_dir: str, target: str):
        self.target = target
        self.scan_dir = os.path.join(base_dir, target)
        os.makedirs(self.scan_dir, exist_ok=True)

        # Create subdirectories for modules that output folders
        for subdir in ("screenshots", "javascript"):
            os.makedirs(os.path.join(self.scan_dir, subdir), exist_ok=True)

        # Write scan metadata
        meta = {
            "target": target,
            "started_at": datetime.utcnow().isoformat() + "Z",
            "version": "1.0.0",
        }
        meta_path = os.path.join(self.scan_dir, ".scan_meta.json")
        if not os.path.exists(meta_path):
            with open(meta_path, "w") as f:
                json.dump(meta, f, indent=2)

    @property
    def path(self) -> str:
        return self.scan_dir

    def file(self, name: str) -> str:
        """Return absolute path for an output file inside the scan dir."""
        return os.path.join(self.scan_dir, name)

    def subdir(self, name: str) -> str:
        """Return absolute path for a subdirectory inside the scan dir."""
        p = os.path.join(self.scan_dir, name)
        os.makedirs(p, exist_ok=True)
        return p

    def write_lines(self, filename: str, lines) -> int:
        """Write an iterable of lines to a file. Returns count written."""
        unique = sorted(set(lines))
        path = self.file(filename)
        with open(path, "w") as f:
            for line in unique:
                f.write(line.rstrip("\n") + "\n")
        return len(unique)

    def write_text(self, filename: str, text: str) -> None:
        """Write raw text to a file."""
        with open(self.file(filename), "w") as f:
            f.write(text)

    def read_lines(self, filename: str) -> list:
        """Read lines from an output file, or return [] if missing."""
        path = self.file(filename)
        if not os.path.exists(path):
            return []
        with open(path, "r") as f:
            return [line.strip() for line in f if line.strip()]

    def previous_scan_dir(self) -> str | None:
        """Return path to the most recent previous scan directory, if any."""
        parent = os.path.dirname(self.scan_dir)
        if not os.path.isdir(parent):
            return None
        # Look for previous scan metadata in same target dir
        meta_path = os.path.join(self.scan_dir, ".scan_meta.json")
        if os.path.exists(meta_path):
            return self.scan_dir
        return None

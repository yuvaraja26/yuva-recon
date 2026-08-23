"""Resume support — tracks completed modules so scans can be continued."""

import os
import json
from datetime import datetime


STATE_FILE = ".zerorecon_state.json"


class ResumeState:
    """Persists scan progress to a JSON state file."""

    def __init__(self, scan_dir: str):
        self.path = os.path.join(scan_dir, STATE_FILE)
        self._state = self._load()

    def _load(self) -> dict:
        if os.path.exists(self.path):
            try:
                with open(self.path, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                pass
        return {"completed": [], "started_at": datetime.utcnow().isoformat() + "Z"}

    def _save(self) -> None:
        with open(self.path, "w") as f:
            json.dump(self._state, f, indent=2)

    def is_completed(self, module_name: str) -> bool:
        return module_name in self._state.get("completed", [])

    def mark_completed(self, module_name: str) -> None:
        if module_name not in self._state.setdefault("completed", []):
            self._state["completed"].append(module_name)
            self._state["last_updated"] = datetime.utcnow().isoformat() + "Z"
            self._save()

    def reset(self) -> None:
        self._state = {"completed": [], "started_at": datetime.utcnow().isoformat() + "Z"}
        self._save()

    @property
    def completed_modules(self) -> list:
        return list(self._state.get("completed", []))

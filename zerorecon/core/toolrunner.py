"""Tool runner — subprocess wrapper for external reconnaissance tools."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class ToolResult:
    """Result of running an external tool."""

    success: bool = False
    stdout: str = ""
    stderr: str = ""
    return_code: int = -1

    @property
    def lines(self) -> List[str]:
        """Return stdout split into non-empty stripped lines."""
        return [line.strip() for line in self.stdout.splitlines() if line.strip()]


class ToolRunner:
    """Execute external recon tools via subprocess with availability checking.

    Provides a clean interface for running CLI tools like subfinder, httpx,
    nmap, etc. with automatic path resolution (including ~/go/bin/) and
    graceful timeout/error handling.
    """

    def __init__(self) -> None:
        self._path_cache: dict[str, str | None] = {}

    def get_tool_path(self, tool_name: str) -> str | None:
        """Return the full path to a tool, checking PATH and ~/go/bin/.

        Results are cached for the lifetime of this ToolRunner instance.
        """
        if tool_name in self._path_cache:
            return self._path_cache[tool_name]

        # Check system PATH first
        path = shutil.which(tool_name)
        if path:
            self._path_cache[tool_name] = path
            return path

        # Check ~/go/bin/ as fallback
        go_bin = os.path.expanduser(f"~/go/bin/{tool_name}")
        if os.path.isfile(go_bin) and os.access(go_bin, os.X_OK):
            self._path_cache[tool_name] = go_bin
            return go_bin

        self._path_cache[tool_name] = None
        return None

    def is_available(self, tool_name: str) -> bool:
        """Check if a tool is installed and accessible."""
        return self.get_tool_path(tool_name) is not None

    def run(
        self,
        cmd: list[str],
        timeout: int = 300,
        input_data: str | None = None,
    ) -> ToolResult:
        """Run a command and capture output.

        The first element of *cmd* is resolved via ``get_tool_path`` so that
        tools in ``~/go/bin/`` are found automatically.

        Args:
            cmd: Command and arguments to execute.
            timeout: Maximum execution time in seconds.
            input_data: Optional string to send to stdin.

        Returns:
            A ``ToolResult`` with stdout, stderr, and return code.
        """
        # Resolve tool path
        resolved = self.get_tool_path(cmd[0])
        if resolved:
            cmd = [resolved] + cmd[1:]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                input=input_data,
            )
            return ToolResult(
                success=proc.returncode == 0,
                stdout=proc.stdout,
                stderr=proc.stderr,
                return_code=proc.returncode,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                success=False,
                stderr=f"Command timed out after {timeout}s",
                return_code=-1,
            )
        except FileNotFoundError:
            return ToolResult(
                success=False,
                stderr=f"Tool not found: {cmd[0]}",
                return_code=-1,
            )
        except Exception as exc:
            return ToolResult(
                success=False,
                stderr=str(exc),
                return_code=-1,
            )

    def run_with_file_output(
        self,
        cmd: list[str],
        output_file: str,
        timeout: int = 300,
    ) -> ToolResult:
        """Run a tool that writes output to a file, then read the file.

        Returns a ``ToolResult`` whose ``stdout`` contains the file contents.
        """
        result = self.run(cmd, timeout=timeout)

        if os.path.isfile(output_file):
            try:
                with open(output_file, "r") as f:
                    result.stdout = f.read()
                result.success = True
            except Exception as exc:
                result.stderr += f"\nFailed to read output file: {exc}"

        return result

    def run_with_stdin_file(
        self,
        cmd: list[str],
        input_lines: list[str],
        timeout: int = 300,
    ) -> ToolResult:
        """Write input lines to a temp file, substitute into cmd, then run.

        Any occurrence of ``{INPUT_FILE}`` in *cmd* is replaced with the
        temporary file path.
        """
        tmp = None
        try:
            tmp = tempfile.NamedTemporaryFile(
                mode="w", suffix=".txt", delete=False,
            )
            tmp.write("\n".join(input_lines) + "\n")
            tmp.close()

            resolved_cmd = [
                arg.replace("{INPUT_FILE}", tmp.name) for arg in cmd
            ]
            return self.run(resolved_cmd, timeout=timeout)
        finally:
            if tmp and os.path.exists(tmp.name):
                os.unlink(tmp.name)


# Module-level singleton
tool_runner = ToolRunner()

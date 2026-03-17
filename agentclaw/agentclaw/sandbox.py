"""Sandbox utilities for safe tool execution."""

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


@dataclass
class SandboxConfig:
    """Configuration for sandboxed execution."""
    allowed_paths: List[Path]
    blocked_commands: List[str]
    max_file_size: int = 10 * 1024 * 1024  # 10MB
    allow_network: bool = False
    allow_shell: bool = False


class Sandbox:
    """Simple sandbox for restricting tool operations."""

    DANGEROUS_PATTERNS = [
        "rm -rf /",
        "rm -rf /*",
        "rm -rf ~",
        "mkfs",
        "dd if=/dev/zero",
        ":(){:|:&};:",  # Fork bomb
        "> /dev/sda",
        "curl.*|.*bash",
        "wget.*|.*sh",
    ]

    def __init__(self, config: Optional[SandboxConfig] = None):
        self.config = config or self._default_config()

    def _default_config(self) -> SandboxConfig:
        """Create default sandbox configuration."""
        # Create a temporary directory for sandbox operations
        temp_dir = Path(tempfile.gettempdir()) / "agentclaw_sandbox"
        temp_dir.mkdir(exist_ok=True)

        return SandboxConfig(
            allowed_paths=[temp_dir],
            blocked_commands=self.DANGEROUS_PATTERNS,
            allow_network=False,
            allow_shell=False
        )

    def is_path_allowed(self, path: str) -> bool:
        """Check if a path is within allowed directories."""
        target = Path(path).resolve()

        for allowed in self.config.allowed_paths:
            try:
                target.relative_to(allowed.resolve())
                return True
            except ValueError:
                continue

        return False

    def is_command_safe(self, command: str) -> tuple:
        """Check if a shell command is safe to execute."""
        command_lower = command.lower()

        for pattern in self.config.blocked_commands:
            if pattern.lower() in command_lower:
                return False, f"Command matches dangerous pattern: {pattern}"

        return True, "Command appears safe"

    def validate_file_operation(self, path: str, operation: str) -> tuple:
        """Validate a file operation."""
        # Check for path traversal
        resolved = Path(path).resolve()

        # Check if path is allowed
        if not self.is_path_allowed(path):
            return False, f"Path '{path}' is outside allowed directories"

        # Check for suspicious patterns
        suspicious = ["..", "~", "/etc/", "/root/", "/var/", "/usr/", "/bin/", "/sbin/"]
        for pattern in suspicious:
            if pattern in str(resolved):
                return False, f"Path contains suspicious pattern: {pattern}"

        return True, "File operation allowed"

    def create_restricted_environment(self) -> dict:
        """Create a restricted environment for tool execution."""
        env = os.environ.copy()

        # Remove sensitive environment variables
        sensitive_vars = [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "PRIVATE_KEY",
            "SECRET_KEY",
            "DATABASE_URL",
            "API_KEY"
        ]

        for var in sensitive_vars:
            if var in env:
                del env[var]

        return env


def create_sandbox(allowed_dirs: Optional[List[str]] = None) -> Sandbox:
    """Create a sandbox with optional custom allowed directories."""
    if allowed_dirs:
        paths = [Path(d) for d in allowed_dirs]
        config = SandboxConfig(allowed_paths=paths, blocked_commands=Sandbox.DANGEROUS_PATTERNS)
        return Sandbox(config)
    return Sandbox()

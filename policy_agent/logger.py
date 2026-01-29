"""Structured logging for the policy agent."""

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from . import config


class JSONFormatter(logging.Formatter):
    """Format log records as JSON."""

    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
        }
        
        # Add extra fields if present
        if hasattr(record, "extra_data"):
            log_data["data"] = record.extra_data
        
        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = self.formatException(record.exc_info)
        
        return json.dumps(log_data)


class PolicyLogger:
    """Logger for policy agent operations."""

    def __init__(self, name: str = "policy-agent"):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(getattr(logging, config.LOG_LEVEL.upper()))
        
        # Prevent duplicate handlers
        if not self.logger.handlers:
            self._setup_handlers()

    def _setup_handlers(self) -> None:
        """Set up log handlers."""
        # Console handler (always)
        console_handler = logging.StreamHandler(sys.stderr)
        
        if config.LOG_FORMAT == "json":
            console_handler.setFormatter(JSONFormatter())
        else:
            console_handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
                )
            )
        
        self.logger.addHandler(console_handler)
        
        # File handler (if path is writable)
        try:
            log_dir = config.LOG_FILE.parent
            log_dir.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(config.LOG_FILE)
            file_handler.setFormatter(JSONFormatter())
            self.logger.addHandler(file_handler)
        except (PermissionError, OSError):
            # Can't write to log file, continue with console only
            pass

    def _log(
        self,
        level: int,
        message: str,
        data: Optional[Dict[str, Any]] = None
    ) -> None:
        """Log with optional structured data."""
        record = self.logger.makeRecord(
            self.logger.name,
            level,
            "",
            0,
            message,
            (),
            None
        )
        if data:
            record.extra_data = data
        self.logger.handle(record)

    def info(self, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        """Log info message."""
        self._log(logging.INFO, message, data)

    def warning(self, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        """Log warning message."""
        self._log(logging.WARNING, message, data)

    def error(self, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        """Log error message."""
        self._log(logging.ERROR, message, data)

    def debug(self, message: str, data: Optional[Dict[str, Any]] = None) -> None:
        """Log debug message."""
        self._log(logging.DEBUG, message, data)

    # Audit-specific logging methods
    def audit_baseline_applied(self) -> None:
        """Log baseline enforcement."""
        self.info("Baseline enforcement applied", {"action": "baseline_applied"})

    def audit_baseline_reset(self) -> None:
        """Log baseline reset."""
        self.info("Baseline reset completed", {"action": "baseline_reset"})

    def audit_policy_applied(self, role: str, folder_count: int, domain_count: int) -> None:
        """Log policy application."""
        self.info(
            f"Policy applied for role: {role}",
            {
                "action": "policy_applied",
                "role": role,
                "folder_rules": folder_count,
                "allowed_domains": domain_count
            }
        )

    def audit_folder_permission(self, path: str, permission: str, success: bool) -> None:
        """Log folder permission change."""
        self.info(
            f"Folder permission set: {path} -> {permission}",
            {
                "action": "folder_permission",
                "path": path,
                "permission": permission,
                "success": success
            }
        )

    def audit_network_allowlist(self, domains: list, success: bool) -> None:
        """Log network allowlist update."""
        self.info(
            f"Network allowlist updated: {len(domains)} domains",
            {
                "action": "network_allowlist",
                "domain_count": len(domains),
                "domains": domains,
                "success": success
            }
        )

    def audit_session_start(self, role: str) -> None:
        """Log session start."""
        self.info(f"Session started for role: {role}", {"action": "session_start", "role": role})

    def audit_session_end(self) -> None:
        """Log session end."""
        self.info("Session ended", {"action": "session_end"})

    def audit_error(self, operation: str, error: str) -> None:
        """Log enforcement error."""
        self.error(
            f"Enforcement error during {operation}: {error}",
            {"action": "error", "operation": operation, "error": error}
        )


# Global logger instance
logger = PolicyLogger()

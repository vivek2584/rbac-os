"""Baseline enforcement module.

Resets the system to a secure default state before applying any role-based policies.
"""

import subprocess
from pathlib import Path
from typing import List, Tuple

from . import config
from .logger import logger


class BaselineEnforcementError(Exception):
    """Raised when baseline enforcement fails."""
    pass


class BaselineEnforcer:
    """Enforces secure baseline state on the workspace."""

    def __init__(self, dry_run: bool = None):
        self.dry_run = dry_run if dry_run is not None else config.DRY_RUN
        self.workspace_root = config.WORKSPACE_ROOT
        self.workspace_user = config.WORKSPACE_USER

    def _run_command(self, cmd: List[str], check: bool = True) -> Tuple[int, str, str]:
        """Run a system command.
        
        Returns:
            Tuple of (return_code, stdout, stderr)
        """
        if self.dry_run:
            logger.debug(f"[DRY RUN] Would execute: {' '.join(cmd)}")
            return (0, "", "")
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30
            )
            if check and result.returncode != 0:
                raise BaselineEnforcementError(
                    f"Command failed: {' '.join(cmd)}\n"
                    f"stderr: {result.stderr}"
                )
            return (result.returncode, result.stdout, result.stderr)
        except subprocess.TimeoutExpired:
            raise BaselineEnforcementError(f"Command timed out: {' '.join(cmd)}")
        except FileNotFoundError:
            raise BaselineEnforcementError(f"Command not found: {cmd[0]}")

    def lock_all_workspace_folders(self) -> None:
        """Remove all permissions for workspace user on all workspace folders."""
        if not self.workspace_root.exists():
            logger.warning(f"Workspace root does not exist: {self.workspace_root}")
            return

        # Remove all ACLs for workspace user on workspace root
        cmd = [
            "setfacl",
            "-R",  # Recursive
            "-b",  # Remove all extended ACL entries
            str(self.workspace_root)
        ]
        self._run_command(cmd)

        # Set default deny for workspace user
        cmd = [
            "setfacl",
            "-R",
            "-m",
            f"u:{self.workspace_user}:---",
            str(self.workspace_root)
        ]
        self._run_command(cmd)

        # Also set default ACL for new files
        cmd = [
            "setfacl",
            "-R",
            "-d",
            "-m",
            f"u:{self.workspace_user}:---",
            str(self.workspace_root)
        ]
        self._run_command(cmd)

        logger.info(
            "Locked all workspace folders",
            {"path": str(self.workspace_root), "user": self.workspace_user}
        )

    def clear_proxy_allowlist(self) -> None:
        """Clear the proxy allowlist to deny all internet access."""
        proxy_config = config.PROXY_CONFIG_PATH
        
        try:
            if self.dry_run:
                logger.debug(f"[DRY RUN] Would clear {proxy_config}")
            else:
                # Ensure parent directory exists
                proxy_config.parent.mkdir(parents=True, exist_ok=True)
                # Write empty allowlist
                proxy_config.write_text("")
            
            logger.info("Cleared proxy allowlist", {"path": str(proxy_config)})
        except PermissionError:
            raise BaselineEnforcementError(
                f"Permission denied writing to {proxy_config}"
            )

    def reload_proxy_service(self) -> None:
        """Reload the proxy service to apply allowlist changes."""
        cmd = ["systemctl", "reload", config.PROXY_SERVICE_NAME]
        try:
            self._run_command(cmd)
            logger.info("Reloaded proxy service", {"service": config.PROXY_SERVICE_NAME})
        except BaselineEnforcementError as e:
            # Try restart if reload fails
            logger.warning(f"Reload failed, attempting restart: {e}")
            cmd = ["systemctl", "restart", config.PROXY_SERVICE_NAME]
            self._run_command(cmd)
            logger.info("Restarted proxy service", {"service": config.PROXY_SERVICE_NAME})

    def verify_no_sudo(self) -> bool:
        """Verify that workspace user does not have sudo access.
        
        Note: This is a verification step, not enforcement.
        Sudo access should be configured in the golden image.
        """
        cmd = ["sudo", "-l", "-U", self.workspace_user]
        try:
            returncode, stdout, stderr = self._run_command(cmd, check=False)
            # Check if user has any sudo privileges
            has_sudo = "may run" in stdout.lower() and "not allowed" not in stdout.lower()
            if has_sudo:
                logger.warning(
                    "Workspace user has sudo access - this is a security risk",
                    {"user": self.workspace_user, "sudo_output": stdout}
                )
                return False
            return True
        except BaselineEnforcementError:
            # If we can't check, assume it's configured correctly
            logger.debug("Could not verify sudo status")
            return True

    def apply(self) -> None:
        """Apply full baseline enforcement.
        
        This should be called:
        1. At the start of every session
        2. After every session ends
        3. On any enforcement error (fail-closed)
        """
        logger.info("Applying baseline enforcement...")
        
        errors = []
        
        # Step 1: Lock all workspace folders
        try:
            self.lock_all_workspace_folders()
        except BaselineEnforcementError as e:
            errors.append(f"folder lock: {e}")
            logger.audit_error("lock_folders", str(e))
        
        # Step 2: Clear proxy allowlist (deny all internet)
        try:
            self.clear_proxy_allowlist()
        except BaselineEnforcementError as e:
            errors.append(f"proxy clear: {e}")
            logger.audit_error("clear_proxy", str(e))
        
        # Step 3: Reload proxy service
        try:
            self.reload_proxy_service()
        except BaselineEnforcementError as e:
            errors.append(f"proxy reload: {e}")
            logger.audit_error("reload_proxy", str(e))
        
        # Step 4: Verify no sudo (warning only)
        self.verify_no_sudo()
        
        if errors:
            error_msg = "; ".join(errors)
            logger.error(f"Baseline enforcement had errors: {error_msg}")
            if config.FAIL_CLOSED:
                raise BaselineEnforcementError(
                    f"Baseline enforcement failed (fail-closed mode): {error_msg}"
                )
        else:
            logger.audit_baseline_applied()

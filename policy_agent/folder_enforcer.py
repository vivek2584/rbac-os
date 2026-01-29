"""Folder access enforcement using POSIX ACLs."""

import subprocess
from pathlib import Path
from typing import List, Tuple

from . import config
from .logger import logger
from .models import FolderPermission, FolderPolicy


class FolderEnforcementError(Exception):
    """Raised when folder enforcement fails."""
    pass


class FolderEnforcer:
    """Enforces folder access permissions using POSIX ACLs."""

    # Map permission levels to ACL strings
    PERMISSION_MAP = {
        FolderPermission.READ: "r-x",   # read + execute (for directory traversal)
        FolderPermission.WRITE: "rwx",  # read + write + execute
        FolderPermission.NONE: "---",   # no access
    }

    def __init__(self, dry_run: bool = None):
        self.dry_run = dry_run if dry_run is not None else config.DRY_RUN
        self.workspace_root = config.WORKSPACE_ROOT
        self.workspace_user = config.WORKSPACE_USER

    def _run_command(self, cmd: List[str], check: bool = True) -> Tuple[int, str, str]:
        """Run a system command."""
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
                raise FolderEnforcementError(
                    f"Command failed: {' '.join(cmd)}\n"
                    f"stderr: {result.stderr}"
                )
            return (result.returncode, result.stdout, result.stderr)
        except subprocess.TimeoutExpired:
            raise FolderEnforcementError(f"Command timed out: {' '.join(cmd)}")
        except FileNotFoundError:
            raise FolderEnforcementError(f"Command not found: {cmd[0]}")

    def _validate_path(self, path: str) -> Path:
        """Validate that path is safe to modify.
        
        Security checks:
        1. Path must be under workspace root
        2. No path traversal (..)
        3. Path should exist
        """
        path_obj = Path(path)
        
        # Check for path traversal
        if ".." in path:
            raise FolderEnforcementError(f"Path traversal not allowed: {path}")
        
        # Ensure path is under workspace root
        try:
            # Resolve to absolute path and check if it's under workspace
            resolved = path_obj.resolve()
            workspace_resolved = self.workspace_root.resolve()
            
            if not str(resolved).startswith(str(workspace_resolved)):
                raise FolderEnforcementError(
                    f"Path must be under {self.workspace_root}: {path}"
                )
        except (OSError, ValueError) as e:
            raise FolderEnforcementError(f"Invalid path {path}: {e}")
        
        return path_obj

    def _ensure_path_exists(self, path: Path) -> None:
        """Create the path if it doesn't exist."""
        if self.dry_run:
            logger.debug(f"[DRY RUN] Would ensure path exists: {path}")
            return
            
        try:
            if not path.exists():
                path.mkdir(parents=True, exist_ok=True)
                logger.info(f"Created directory: {path}")
        except PermissionError:
            raise FolderEnforcementError(f"Cannot create directory: {path}")

    def set_folder_permission(
        self,
        path: str,
        permission: FolderPermission
    ) -> None:
        """Set ACL permission for a folder.
        
        Args:
            path: Absolute path to the folder
            permission: Permission level to apply
        """
        path_obj = self._validate_path(path)
        acl_perms = self.PERMISSION_MAP[permission]
        
        # Ensure the path exists
        self._ensure_path_exists(path_obj)
        
        # Set ACL for the workspace user
        # -m: modify ACL
        # -R: recursive (apply to all files/subdirectories)
        cmd = [
            "setfacl",
            "-R",
            "-m",
            f"u:{self.workspace_user}:{acl_perms}",
            str(path_obj)
        ]
        
        try:
            self._run_command(cmd)
            
            # Also set default ACL for new files created in this directory
            default_cmd = [
                "setfacl",
                "-R",
                "-d",
                "-m",
                f"u:{self.workspace_user}:{acl_perms}",
                str(path_obj)
            ]
            self._run_command(default_cmd)
            
            logger.audit_folder_permission(path, permission.value, success=True)
            
        except FolderEnforcementError as e:
            logger.audit_folder_permission(path, permission.value, success=False)
            raise

    def apply_policies(self, folder_policies: List[FolderPolicy]) -> None:
        """Apply a list of folder policies.
        
        Args:
            folder_policies: List of FolderPolicy objects
        """
        errors = []
        
        for policy in folder_policies:
            try:
                self.set_folder_permission(policy.path, policy.permission)
            except FolderEnforcementError as e:
                errors.append(f"{policy.path}: {e}")
                logger.audit_error("folder_permission", str(e))
        
        if errors:
            error_msg = "; ".join(errors)
            if config.FAIL_CLOSED:
                raise FolderEnforcementError(
                    f"Folder enforcement failed: {error_msg}"
                )
            else:
                logger.warning(f"Some folder permissions failed: {error_msg}")

    def get_current_acl(self, path: str) -> str:
        """Get current ACL for a path (for debugging/verification)."""
        path_obj = self._validate_path(path)
        
        cmd = ["getfacl", str(path_obj)]
        try:
            _, stdout, _ = self._run_command(cmd)
            return stdout
        except FolderEnforcementError:
            return ""

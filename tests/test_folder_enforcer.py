"""Tests for folder enforcement."""

import pytest
from unittest.mock import MagicMock, patch

from policy_agent.folder_enforcer import FolderEnforcer, FolderEnforcementError
from policy_agent.models import FolderPermission, FolderPolicy


class TestFolderEnforcer:
    """Tests for FolderEnforcer."""

    def test_permission_mapping(self):
        """Verify permission to ACL mapping."""
        enforcer = FolderEnforcer(dry_run=True)
        assert enforcer.PERMISSION_MAP[FolderPermission.READ] == "r-x"
        assert enforcer.PERMISSION_MAP[FolderPermission.WRITE] == "rwx"
        assert enforcer.PERMISSION_MAP[FolderPermission.NONE] == "---"

    def test_validate_path_rejects_traversal(self):
        """Should reject path traversal attempts."""
        enforcer = FolderEnforcer(dry_run=True)
        with pytest.raises(FolderEnforcementError) as exc_info:
            enforcer._validate_path("/workspace/../etc/passwd")
        assert "traversal" in str(exc_info.value).lower()

    def test_validate_path_rejects_non_workspace(self):
        """Should reject paths outside workspace."""
        enforcer = FolderEnforcer(dry_run=True)
        with pytest.raises(FolderEnforcementError) as exc_info:
            enforcer._validate_path("/etc/passwd")
        assert "must be under" in str(exc_info.value)

    def test_run_command_dry_run(self):
        """Dry run _run_command should return success without executing."""
        enforcer = FolderEnforcer(dry_run=True)
        result = enforcer._run_command(["echo", "test"])
        assert result == (0, "", "")

    @patch("policy_agent.folder_enforcer.subprocess.run")
    def test_run_command_success(self, mock_run):
        """Should return command output on success."""
        mock_run.return_value = MagicMock(
            returncode=0, 
            stdout="output", 
            stderr=""
        )
        
        enforcer = FolderEnforcer(dry_run=False)
        result = enforcer._run_command(["echo", "test"])
        
        assert result[0] == 0
        mock_run.assert_called_once()

    def test_dry_run_set_folder_permission(self):
        """Dry run should not execute setfacl."""
        enforcer = FolderEnforcer(dry_run=True)
        with patch("policy_agent.folder_enforcer.subprocess.run") as mock_run:
            enforcer.set_folder_permission("/workspace/test", FolderPermission.READ)
            mock_run.assert_not_called()

    def test_apply_policies_dry_run(self):
        """Should apply multiple folder policies in dry run."""
        enforcer = FolderEnforcer(dry_run=True)
        policies = [
            FolderPolicy(path="/workspace/docs", permission=FolderPermission.READ),
            FolderPolicy(path="/workspace/code", permission=FolderPermission.WRITE),
        ]
        
        # Dry run should not raise
        enforcer.apply_policies(policies)

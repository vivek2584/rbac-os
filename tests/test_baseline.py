"""Tests for baseline enforcement."""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from pathlib import Path

from policy_agent.baseline import BaselineEnforcer, BaselineEnforcementError


class TestBaselineEnforcer:
    """Tests for BaselineEnforcer."""

    def test_dry_run_mode(self):
        """Dry run should not execute commands."""
        enforcer = BaselineEnforcer(dry_run=True)
        # Should not raise - workspace doesn't need to exist in dry run
        enforcer.lock_all_workspace_folders()
        enforcer.clear_proxy_allowlist()

    def test_run_command_dry_run(self):
        """Dry run _run_command should return success without executing."""
        enforcer = BaselineEnforcer(dry_run=True)
        result = enforcer._run_command(["echo", "test"])
        assert result == (0, "", "")

    @patch("policy_agent.baseline.subprocess.run")
    def test_run_command_success(self, mock_run):
        """Should return command output on success."""
        mock_run.return_value = MagicMock(
            returncode=0, 
            stdout="output", 
            stderr=""
        )
        
        enforcer = BaselineEnforcer(dry_run=False)
        result = enforcer._run_command(["echo", "test"])
        
        assert result[0] == 0
        assert result[1] == "output"
        mock_run.assert_called_once()

    @patch("policy_agent.baseline.subprocess.run")
    def test_run_command_failure(self, mock_run):
        """Should raise error on command failure."""
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="",
            stderr="error"
        )
        
        enforcer = BaselineEnforcer(dry_run=False)
        with pytest.raises(BaselineEnforcementError):
            enforcer._run_command(["false"])

    def test_clear_proxy_allowlist_dry_run(self, tmp_path):
        """Dry run should not write files."""
        enforcer = BaselineEnforcer(dry_run=True)
        proxy_path = tmp_path / "allowed.txt"
        
        with patch("policy_agent.baseline.config.PROXY_CONFIG_PATH", proxy_path):
            enforcer.clear_proxy_allowlist()
        
        # File should not exist in dry run
        assert not proxy_path.exists()

    def test_clear_proxy_allowlist(self, tmp_path):
        """Should write empty file to proxy config."""
        enforcer = BaselineEnforcer(dry_run=False)
        proxy_path = tmp_path / "allowed.txt"
        proxy_path.write_text("existing.com")
        
        with patch("policy_agent.baseline.config.PROXY_CONFIG_PATH", proxy_path):
            enforcer.clear_proxy_allowlist()
        
        assert proxy_path.exists()
        assert proxy_path.read_text() == ""

    @patch("policy_agent.baseline.subprocess.run")
    def test_verify_no_sudo_returns_true(self, mock_run):
        """Should return True if user has no sudo."""
        mock_run.return_value = MagicMock(
            returncode=1,
            stdout="not allowed",
            stderr=""
        )
        
        enforcer = BaselineEnforcer(dry_run=False)
        assert enforcer.verify_no_sudo() is True

    @patch("policy_agent.baseline.subprocess.run")
    def test_verify_no_sudo_returns_false(self, mock_run):
        """Should return False if user has sudo."""
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="User may run the following commands",
            stderr=""
        )
        
        enforcer = BaselineEnforcer(dry_run=False)
        assert enforcer.verify_no_sudo() is False

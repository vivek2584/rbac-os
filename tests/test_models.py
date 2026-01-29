"""Tests for policy models."""

import pytest
from pydantic import ValidationError

from policy_agent.models import (
    FolderPermission,
    FolderPolicy,
    InternetPolicy,
    Policy,
)


class TestFolderPermission:
    """Tests for FolderPermission enum."""

    def test_valid_permissions(self):
        assert FolderPermission.READ.value == "read"
        assert FolderPermission.WRITE.value == "write"
        assert FolderPermission.NONE.value == "none"

    def test_from_string(self):
        assert FolderPermission("read") == FolderPermission.READ
        assert FolderPermission("write") == FolderPermission.WRITE
        assert FolderPermission("none") == FolderPermission.NONE


class TestFolderPolicy:
    """Tests for FolderPolicy model."""

    def test_valid_policy(self):
        policy = FolderPolicy(path="/workspace/docs", permission="read")
        assert policy.path == "/workspace/docs"
        assert policy.permission == FolderPermission.READ

    def test_rejects_non_workspace_path(self):
        with pytest.raises(ValidationError) as exc_info:
            FolderPolicy(path="/etc/passwd", permission="read")
        assert "must be under /workspace" in str(exc_info.value)

    def test_rejects_path_traversal(self):
        with pytest.raises(ValidationError) as exc_info:
            FolderPolicy(path="/workspace/../etc/passwd", permission="read")
        assert "traversal" in str(exc_info.value).lower()

    def test_rejects_invalid_permission(self):
        with pytest.raises(ValidationError):
            FolderPolicy(path="/workspace/docs", permission="admin")


class TestInternetPolicy:
    """Tests for InternetPolicy model."""

    def test_valid_domains(self):
        policy = InternetPolicy(allow=["google.com", "stackoverflow.com"])
        assert "google.com" in policy.allow
        assert "stackoverflow.com" in policy.allow

    def test_normalizes_domains(self):
        policy = InternetPolicy(
            allow=["GOOGLE.COM", "https://github.com", "example.com/path"]
        )
        assert "google.com" in policy.allow
        assert "github.com" in policy.allow
        assert "example.com" in policy.allow

    def test_empty_allowlist(self):
        policy = InternetPolicy(allow=[])
        assert policy.allow == []

    def test_filters_empty_strings(self):
        policy = InternetPolicy(allow=["google.com", "", "  "])
        assert policy.allow == ["google.com"]


class TestPolicy:
    """Tests for complete Policy model."""

    def test_full_policy(self):
        policy = Policy(
            role="intern",
            folders=[
                {"path": "/workspace/docs", "permission": "read"},
                {"path": "/workspace/code", "permission": "write"},
            ],
            internet={"allow": ["google.com"]},
        )
        assert policy.role == "intern"
        assert len(policy.folders) == 2
        assert policy.get_allowed_domains() == ["google.com"]

    def test_role_normalization(self):
        policy = Policy(role="  INTERN  ", folders=[])
        assert policy.role == "intern"

    def test_rejects_empty_role(self):
        with pytest.raises(ValidationError):
            Policy(role="", folders=[])
        with pytest.raises(ValidationError):
            Policy(role="   ", folders=[])

    def test_optional_internet(self):
        policy = Policy(role="guest", folders=[])
        assert policy.internet is None
        assert policy.get_allowed_domains() == []

    def test_get_folder_permission(self):
        policy = Policy(
            role="dev",
            folders=[
                {"path": "/workspace/code", "permission": "write"},
                {"path": "/workspace/docs", "permission": "read"},
            ],
        )
        assert policy.get_folder_permission("/workspace/code") == FolderPermission.WRITE
        assert policy.get_folder_permission("/workspace/docs") == FolderPermission.READ
        # Unknown path defaults to NONE
        assert policy.get_folder_permission("/workspace/other") == FolderPermission.NONE

    def test_from_json(self):
        json_data = {
            "role": "analyst",
            "folders": [{"path": "/workspace/data", "permission": "read"}],
            "internet": {"allow": ["tableau.com"]},
        }
        policy = Policy.model_validate(json_data)
        assert policy.role == "analyst"
        assert len(policy.folders) == 1

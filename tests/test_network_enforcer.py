"""Tests for network enforcement."""

import pytest
from unittest.mock import MagicMock, patch

from policy_agent.network_enforcer import NetworkEnforcer, NetworkEnforcementError


class TestNetworkEnforcer:
    """Tests for NetworkEnforcer."""

    def test_validate_domain_basic(self):
        """Should validate basic domain names."""
        enforcer = NetworkEnforcer(dry_run=True)
        assert enforcer._validate_domain("google.com") == "google.com"
        assert enforcer._validate_domain("GOOGLE.COM") == "google.com"
        assert enforcer._validate_domain("  google.com  ") == "google.com"

    def test_validate_domain_strips_protocol(self):
        """Should strip protocol from domains."""
        enforcer = NetworkEnforcer(dry_run=True)
        assert enforcer._validate_domain("https://google.com") == "google.com"
        assert enforcer._validate_domain("http://example.com") == "example.com"

    def test_validate_domain_strips_path(self):
        """Should strip path from domains."""
        enforcer = NetworkEnforcer(dry_run=True)
        assert enforcer._validate_domain("google.com/search") == "google.com"

    def test_validate_domain_strips_port(self):
        """Should strip port from domains."""
        enforcer = NetworkEnforcer(dry_run=True)
        assert enforcer._validate_domain("google.com:443") == "google.com"

    def test_validate_domain_rejects_empty(self):
        """Should reject empty domains."""
        enforcer = NetworkEnforcer(dry_run=True)
        with pytest.raises(NetworkEnforcementError):
            enforcer._validate_domain("")

    def test_validate_domain_rejects_dangerous(self):
        """Should reject domains with dangerous characters."""
        enforcer = NetworkEnforcer(dry_run=True)
        dangerous = ["*.com", "google.com; rm -rf /", "test|cat"]
        for domain in dangerous:
            with pytest.raises(NetworkEnforcementError):
                enforcer._validate_domain(domain)

    def test_validate_domain_allows_localhost(self):
        """Should allow localhost without TLD."""
        enforcer = NetworkEnforcer(dry_run=True)
        assert enforcer._validate_domain("localhost") == "localhost"

    def test_write_allowlist(self, tmp_path):
        """Should write domains to allowlist file."""
        enforcer = NetworkEnforcer(dry_run=False)
        allowlist_path = tmp_path / "allowed_domains.txt"
        
        # Patch the instance attribute directly
        enforcer.proxy_config_path = allowlist_path
        enforcer.write_allowlist(["google.com", "github.com"])
        
        content = allowlist_path.read_text()
        assert "google.com" in content
        assert ".google.com" in content
        assert "github.com" in content

    def test_write_allowlist_deduplicates(self, tmp_path):
        """Should deduplicate domains."""
        enforcer = NetworkEnforcer(dry_run=False)
        allowlist_path = tmp_path / "allowed_domains.txt"
        
        enforcer.proxy_config_path = allowlist_path
        enforcer.write_allowlist(["google.com", "GOOGLE.COM", "google.com"])
        
        content = allowlist_path.read_text()
        # Should appear twice (domain + subdomain wildcard)
        assert content.count("google.com") == 2

    def test_clear_allowlist(self, tmp_path):
        """Should write empty allowlist."""
        enforcer = NetworkEnforcer(dry_run=False)
        allowlist_path = tmp_path / "allowed_domains.txt"
        allowlist_path.write_text("existing.com\n")
        
        enforcer.proxy_config_path = allowlist_path
        enforcer.clear_allowlist()
        
        assert allowlist_path.read_text() == ""

    def test_dry_run_no_file_write(self, tmp_path):
        """Dry run should not write files."""
        enforcer = NetworkEnforcer(dry_run=True)
        allowlist_path = tmp_path / "allowed_domains.txt"
        
        enforcer.proxy_config_path = allowlist_path
        enforcer.write_allowlist(["google.com"])
        
        assert not allowlist_path.exists()

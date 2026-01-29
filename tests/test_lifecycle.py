"""Tests for session lifecycle management."""

import pytest
from unittest.mock import MagicMock, patch

from policy_agent.lifecycle import SessionLifecycle, SessionState, LifecycleError
from policy_agent.models import Policy


class TestSessionLifecycle:
    """Tests for SessionLifecycle."""

    def get_sample_policy(self):
        """Create a sample policy for testing."""
        return Policy(
            role="intern",
            folders=[
                {"path": "/workspace/docs", "permission": "read"},
                {"path": "/workspace/code", "permission": "none"},
            ],
            internet={"allow": ["google.com", "stackoverflow.com"]},
        )

    def test_initial_state_idle(self):
        """Should start in IDLE state."""
        lifecycle = SessionLifecycle(dry_run=True)
        assert lifecycle.state == SessionState.IDLE
        assert lifecycle.current_policy is None

    def test_start_session(self):
        """Should apply baseline then policy."""
        lifecycle = SessionLifecycle(dry_run=True)
        policy = self.get_sample_policy()
        lifecycle.start_session(policy)
        
        assert lifecycle.state == SessionState.ACTIVE
        assert lifecycle.current_policy == policy

    def test_end_session(self):
        """Should reset to baseline and clear policy."""
        lifecycle = SessionLifecycle(dry_run=True)
        policy = self.get_sample_policy()
        lifecycle.start_session(policy)
        lifecycle.end_session()
        
        assert lifecycle.state == SessionState.IDLE
        assert lifecycle.current_policy is None

    def test_update_policy(self):
        """Should allow policy updates mid-session."""
        lifecycle = SessionLifecycle(dry_run=True)
        lifecycle.start_session(self.get_sample_policy())
        
        new_policy = Policy(
            role="developer",
            folders=[{"path": "/workspace/code", "permission": "write"}],
            internet={"allow": ["github.com"]},
        )
        lifecycle.update_policy(new_policy)
        
        assert lifecycle.state == SessionState.ACTIVE
        assert lifecycle.current_policy.role == "developer"

    def test_update_policy_from_idle(self):
        """Update from IDLE should start a new session."""
        lifecycle = SessionLifecycle(dry_run=True)
        policy = self.get_sample_policy()
        lifecycle.update_policy(policy)
        
        assert lifecycle.state == SessionState.ACTIVE
        assert lifecycle.current_policy == policy

    def test_get_state(self):
        """Should return current state info."""
        lifecycle = SessionLifecycle(dry_run=True)
        state = lifecycle.get_state()
        assert state["state"] == "idle"
        assert state["role"] is None
        
        lifecycle.start_session(self.get_sample_policy())
        state = lifecycle.get_state()
        assert state["state"] == "active"
        assert state["role"] == "intern"
        assert state["folder_count"] == 2
        assert state["domain_count"] == 2

    def test_emergency_lockdown(self):
        """Emergency lockdown should set error state."""
        lifecycle = SessionLifecycle(dry_run=True)
        lifecycle.start_session(self.get_sample_policy())
        lifecycle.emergency_lockdown()
        
        assert lifecycle.state == SessionState.ERROR
        assert lifecycle.current_policy is None

    def test_session_isolation(self):
        """Policies should not accumulate across sessions."""
        lifecycle = SessionLifecycle(dry_run=True)
        lifecycle.start_session(self.get_sample_policy())
        lifecycle.end_session()
        
        # Start new session with different policy
        new_policy = Policy(
            role="guest",
            folders=[],
            internet={"allow": []},
        )
        lifecycle.start_session(new_policy)
        
        # Should only have new policy
        assert lifecycle.current_policy.role == "guest"
        assert len(lifecycle.current_policy.folders) == 0

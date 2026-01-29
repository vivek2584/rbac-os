"""Session lifecycle management for policy enforcement."""

from enum import Enum
from typing import Optional

from . import config
from .baseline import BaselineEnforcer, BaselineEnforcementError
from .folder_enforcer import FolderEnforcer, FolderEnforcementError
from .logger import logger
from .models import Policy
from .network_enforcer import NetworkEnforcer, NetworkEnforcementError


class SessionState(Enum):
    """States of a policy enforcement session."""
    IDLE = "idle"           # No active session
    BASELINE = "baseline"   # Baseline applied, no policy yet
    ACTIVE = "active"       # Policy applied, session active
    ERROR = "error"         # Error state, deny-all


class LifecycleError(Exception):
    """Raised when lifecycle operations fail."""
    pass


class SessionLifecycle:
    """Manages the lifecycle of policy enforcement sessions.
    
    Ensures proper ordering of operations:
    1. Always apply baseline before policy
    2. Always reset baseline on session end
    3. Policy updates must reset baseline first
    4. Fail-closed on any error
    """

    def __init__(self, dry_run: bool = None):
        self.dry_run = dry_run if dry_run is not None else config.DRY_RUN
        self.state = SessionState.IDLE
        self.current_policy: Optional[Policy] = None
        
        # Initialize enforcers
        self.baseline = BaselineEnforcer(dry_run=self.dry_run)
        self.folder_enforcer = FolderEnforcer(dry_run=self.dry_run)
        self.network_enforcer = NetworkEnforcer(dry_run=self.dry_run)

    def _apply_baseline(self) -> None:
        """Apply baseline enforcement."""
        try:
            self.baseline.apply()
            self.state = SessionState.BASELINE
        except BaselineEnforcementError as e:
            self.state = SessionState.ERROR
            raise LifecycleError(f"Baseline enforcement failed: {e}")

    def _apply_policy_rules(self, policy: Policy) -> None:
        """Apply the policy rules (folders and network)."""
        errors = []
        
        # Apply folder permissions
        try:
            if policy.folders:
                self.folder_enforcer.apply_policies(policy.folders)
        except FolderEnforcementError as e:
            errors.append(f"folder: {e}")
        
        # Apply network allowlist
        try:
            allowed_domains = policy.get_allowed_domains()
            self.network_enforcer.apply_policy(allowed_domains)
        except NetworkEnforcementError as e:
            errors.append(f"network: {e}")
        
        if errors:
            error_msg = "; ".join(errors)
            if config.FAIL_CLOSED:
                self.state = SessionState.ERROR
                # Try to reset to baseline on policy failure
                try:
                    self._apply_baseline()
                except LifecycleError:
                    pass  # Already logged
                raise LifecycleError(f"Policy enforcement failed: {error_msg}")
            else:
                logger.warning(f"Policy enforcement had errors: {error_msg}")
        
        self.current_policy = policy
        self.state = SessionState.ACTIVE

    def start_session(self, policy: Policy) -> None:
        """Start a new enforcement session.
        
        1. Apply baseline (deny-all)
        2. Apply role-based policy
        3. Log session start
        
        Args:
            policy: The policy to enforce
            
        Raises:
            LifecycleError: If enforcement fails
        """
        logger.info(f"Starting session for role: {policy.role}")
        
        # Step 1: Always start with baseline
        self._apply_baseline()
        
        # Step 2: Apply policy
        self._apply_policy_rules(policy)
        
        # Log success
        logger.audit_session_start(policy.role)
        logger.audit_policy_applied(
            role=policy.role,
            folder_count=len(policy.folders),
            domain_count=len(policy.get_allowed_domains())
        )

    def update_policy(self, policy: Policy) -> None:
        """Update the policy for an active session.
        
        This is useful for dynamic role changes without full session restart.
        
        1. Reset to baseline (clear previous policy)
        2. Apply new policy
        
        Args:
            policy: The new policy to enforce
            
        Raises:
            LifecycleError: If enforcement fails
        """
        if self.state == SessionState.IDLE:
            # No active session, just start one
            return self.start_session(policy)
        
        logger.info(f"Updating policy to role: {policy.role}")
        
        # Step 1: Reset to baseline (clears previous policy)
        self._apply_baseline()
        
        # Step 2: Apply new policy
        self._apply_policy_rules(policy)
        
        logger.audit_policy_applied(
            role=policy.role,
            folder_count=len(policy.folders),
            domain_count=len(policy.get_allowed_domains())
        )

    def end_session(self) -> None:
        """End the current session and reset to secure baseline.
        
        This should be called:
        - On user logout
        - On session timeout
        - On explicit session end request
        """
        logger.info("Ending session, resetting to baseline")
        
        # Reset to baseline
        try:
            self._apply_baseline()
        except LifecycleError:
            # Baseline failed, but we should still try to clean up
            self.state = SessionState.ERROR
            raise
        finally:
            self.current_policy = None
        
        self.state = SessionState.IDLE
        logger.audit_session_end()
        logger.audit_baseline_reset()

    def emergency_lockdown(self) -> None:
        """Emergency lockdown - apply most restrictive baseline.
        
        Called on critical errors or security events.
        """
        logger.warning("Emergency lockdown initiated")
        
        try:
            self._apply_baseline()
        except LifecycleError as e:
            logger.error(f"Failed to apply emergency lockdown: {e}")
            # Even if baseline fails, mark as error state
        
        self.state = SessionState.ERROR
        self.current_policy = None

    def get_state(self) -> dict:
        """Get current session state for monitoring."""
        return {
            "state": self.state.value,
            "role": self.current_policy.role if self.current_policy else None,
            "folder_count": len(self.current_policy.folders) if self.current_policy else 0,
            "domain_count": (
                len(self.current_policy.get_allowed_domains())
                if self.current_policy else 0
            ),
        }

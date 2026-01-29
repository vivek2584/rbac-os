"""Network enforcement via proxy allowlist management."""

import subprocess
from pathlib import Path
from typing import List, Tuple

from . import config
from .logger import logger


class NetworkEnforcementError(Exception):
    """Raised when network enforcement fails."""
    pass


class NetworkEnforcer:
    """Manages proxy allowlists for internet access control."""

    def __init__(self, dry_run: bool = None):
        self.dry_run = dry_run if dry_run is not None else config.DRY_RUN
        self.proxy_config_path = config.PROXY_CONFIG_PATH
        self.proxy_service = config.PROXY_SERVICE_NAME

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
                raise NetworkEnforcementError(
                    f"Command failed: {' '.join(cmd)}\n"
                    f"stderr: {result.stderr}"
                )
            return (result.returncode, result.stdout, result.stderr)
        except subprocess.TimeoutExpired:
            raise NetworkEnforcementError(f"Command timed out: {' '.join(cmd)}")
        except FileNotFoundError:
            raise NetworkEnforcementError(f"Command not found: {cmd[0]}")

    def _validate_domain(self, domain: str) -> str:
        """Validate and normalize a domain name.
        
        Returns:
            Normalized domain string
            
        Raises:
            NetworkEnforcementError: If domain is invalid
        """
        domain = domain.strip().lower()
        
        if not domain:
            raise NetworkEnforcementError("Empty domain not allowed")
        
        # Remove protocol if present
        if "://" in domain:
            domain = domain.split("://")[1]
        
        # Remove path if present
        if "/" in domain:
            domain = domain.split("/")[0]
        
        # Remove port if present
        if ":" in domain:
            domain = domain.split(":")[0]
        
        # Basic validation: should contain at least one dot for TLD
        # (exception: localhost)
        if domain != "localhost" and "." not in domain:
            raise NetworkEnforcementError(f"Invalid domain format: {domain}")
        
        # Check for dangerous patterns
        dangerous_patterns = ["*", " ", "\t", "\n", ";", "|", "&"]
        for pattern in dangerous_patterns:
            if pattern in domain:
                raise NetworkEnforcementError(
                    f"Domain contains forbidden character '{pattern}': {domain}"
                )
        
        return domain

    def write_allowlist(self, domains: List[str]) -> None:
        """Write allowed domains to the proxy configuration file.
        
        Args:
            domains: List of domain names to allow
        """
        # Validate and normalize all domains
        validated_domains = []
        for domain in domains:
            try:
                validated = self._validate_domain(domain)
                validated_domains.append(validated)
            except NetworkEnforcementError as e:
                logger.warning(f"Skipping invalid domain: {e}")
        
        # Remove duplicates while preserving order
        seen = set()
        unique_domains = []
        for domain in validated_domains:
            if domain not in seen:
                seen.add(domain)
                unique_domains.append(domain)
        
        # Build allowlist content
        # Format: one domain per line
        # Squid will match these domains and their subdomains
        content_lines = []
        for domain in unique_domains:
            # Add the domain itself
            content_lines.append(domain)
            # Add wildcard for subdomains
            content_lines.append(f".{domain}")
        
        content = "\n".join(content_lines)
        if content:
            content += "\n"
        
        if self.dry_run:
            logger.debug(f"[DRY RUN] Would write to {self.proxy_config_path}:\n{content}")
        else:
            try:
                # Ensure parent directory exists
                self.proxy_config_path.parent.mkdir(parents=True, exist_ok=True)
                
                # Write the allowlist
                self.proxy_config_path.write_text(content)
                
            except PermissionError:
                raise NetworkEnforcementError(
                    f"Permission denied writing to {self.proxy_config_path}"
                )
            except OSError as e:
                raise NetworkEnforcementError(
                    f"Failed to write allowlist: {e}"
                )
        
        logger.audit_network_allowlist(unique_domains, success=True)

    def clear_allowlist(self) -> None:
        """Clear the allowlist (deny all internet access)."""
        self.write_allowlist([])
        logger.info("Cleared proxy allowlist (deny all)")

    def reload_proxy(self) -> None:
        """Reload the proxy service to apply configuration changes."""
        cmd = ["systemctl", "reload", self.proxy_service]
        
        try:
            self._run_command(cmd)
            logger.info(f"Reloaded proxy service: {self.proxy_service}")
        except NetworkEnforcementError:
            # Try restart if reload fails
            logger.warning("Reload failed, attempting restart")
            cmd = ["systemctl", "restart", self.proxy_service]
            self._run_command(cmd)
            logger.info(f"Restarted proxy service: {self.proxy_service}")

    def apply_policy(self, allowed_domains: List[str]) -> None:
        """Apply network policy: update allowlist and reload proxy.
        
        Args:
            allowed_domains: List of domains to allow
        """
        errors = []
        
        try:
            self.write_allowlist(allowed_domains)
        except NetworkEnforcementError as e:
            errors.append(f"write allowlist: {e}")
            logger.audit_error("write_allowlist", str(e))
        
        try:
            self.reload_proxy()
        except NetworkEnforcementError as e:
            errors.append(f"reload proxy: {e}")
            logger.audit_error("reload_proxy", str(e))
        
        if errors:
            error_msg = "; ".join(errors)
            if config.FAIL_CLOSED:
                raise NetworkEnforcementError(
                    f"Network enforcement failed: {error_msg}"
                )
            else:
                logger.warning(f"Network enforcement had errors: {error_msg}")

    def get_current_allowlist(self) -> List[str]:
        """Get current allowlist (for debugging/verification)."""
        try:
            if self.proxy_config_path.exists():
                content = self.proxy_config_path.read_text()
                # Filter out subdomain entries (lines starting with .)
                return [
                    line.strip() 
                    for line in content.splitlines() 
                    if line.strip() and not line.strip().startswith(".")
                ]
        except (PermissionError, OSError):
            pass
        return []

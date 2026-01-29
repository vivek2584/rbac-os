"""Configuration constants for the policy agent."""

import os
from pathlib import Path

# Workspace configuration
WORKSPACE_ROOT = Path("/workspace")
WORKSPACE_USER = os.environ.get("WORKSPACE_USER", "workspace_user")

# Proxy configuration
PROXY_CONFIG_PATH = Path("/etc/squid/allowed_domains.txt")
PROXY_SERVICE_NAME = "squid"

# Logging configuration
LOG_LEVEL = os.environ.get("POLICY_AGENT_LOG_LEVEL", "INFO")
LOG_FORMAT = "json"  # 'json' or 'text'
LOG_FILE = Path("/var/log/policy-agent/agent.log")

# Security settings
FAIL_CLOSED = True  # If True, any error results in deny-all
DRY_RUN = os.environ.get("POLICY_AGENT_DRY_RUN", "false").lower() == "true"

# ACL settings
ACL_DEFAULT_MASK = "r-x"  # Default mask for ACL

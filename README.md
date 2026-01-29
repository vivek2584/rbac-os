# Policy Enforcement Agent

A policy enforcement agent for Secure Workspace Linux VMs that enforces OS-level access controls based on policies received from the gateway server.

## Features

- **Baseline Enforcement**: Resets system to secure defaults before each session
- **Folder Access Control**: Uses POSIX ACLs for granular folder permissions
- **Network Enforcement**: Manages proxy allowlists for internet access control
- **Session Lifecycle**: Handles session start, policy updates, and clean session end

## Installation

```bash
pip install -e .
```

## Usage

### Apply a policy

```bash
policy-agent apply-policy policy.json
```

Or via stdin (for gateway integration):

```bash
cat policy.json | policy-agent apply-policy -
```

### Reset to baseline

```bash
policy-agent reset-baseline
```

### End session

```bash
policy-agent end-session
```

## Policy JSON Format

```json
{
  "role": "intern",
  "folders": [
    { "path": "/workspace/docs", "permission": "read" },
    { "path": "/workspace/code", "permission": "write" },
    { "path": "/workspace/secrets", "permission": "none" }
  ],
  "internet": {
    "allow": ["google.com", "stackoverflow.com"]
  }
}
```

## Permissions

- `read`: Read-only access (r-x)
- `write`: Read-write access (rwx)
- `none`: No access (---)

## Requirements

- Linux with ACL support (`setfacl`, `getfacl`)
- Squid proxy installed and configured
- Python 3.9+

## Security Design

- **Fail-closed**: Any error results in deny-all posture
- **No database access**: Agent only enforces policies from gateway
- **Session isolation**: Policies never accumulate across sessions
- **Workspace scoped**: Only modifies `/workspace/` directory

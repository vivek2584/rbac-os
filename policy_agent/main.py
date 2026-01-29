"""Main entry point for the policy agent."""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from pydantic import ValidationError

from . import __version__
from .lifecycle import LifecycleError, SessionLifecycle
from .logger import logger
from .models import Policy


def load_policy_from_file(path: str) -> Policy:
    """Load and validate policy from a JSON file.
    
    Args:
        path: Path to the JSON file, or '-' for stdin
        
    Returns:
        Validated Policy object
        
    Raises:
        ValueError: If policy is invalid
    """
    try:
        if path == "-":
            # Read from stdin
            content = sys.stdin.read()
        else:
            content = Path(path).read_text()
        
        data = json.loads(content)
        return Policy.model_validate(data)
        
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {e}")
    except ValidationError as e:
        raise ValueError(f"Invalid policy format: {e}")
    except FileNotFoundError:
        raise ValueError(f"Policy file not found: {path}")
    except PermissionError:
        raise ValueError(f"Permission denied reading: {path}")


def cmd_apply_policy(args: argparse.Namespace) -> int:
    """Apply a policy from a JSON file."""
    try:
        policy = load_policy_from_file(args.policy_file)
    except ValueError as e:
        logger.error(f"Failed to load policy: {e}")
        return 1
    
    lifecycle = SessionLifecycle(dry_run=args.dry_run)
    
    try:
        if args.update:
            lifecycle.update_policy(policy)
        else:
            lifecycle.start_session(policy)
        return 0
    except LifecycleError as e:
        logger.error(f"Policy enforcement failed: {e}")
        return 1


def cmd_reset_baseline(args: argparse.Namespace) -> int:
    """Reset system to secure baseline."""
    lifecycle = SessionLifecycle(dry_run=args.dry_run)
    
    try:
        lifecycle.end_session()
        return 0
    except LifecycleError as e:
        logger.error(f"Baseline reset failed: {e}")
        return 1


def cmd_end_session(args: argparse.Namespace) -> int:
    """End the current session."""
    lifecycle = SessionLifecycle(dry_run=args.dry_run)
    
    try:
        lifecycle.end_session()
        return 0
    except LifecycleError as e:
        logger.error(f"Session end failed: {e}")
        return 1


def cmd_status(args: argparse.Namespace) -> int:
    """Show current enforcement status."""
    lifecycle = SessionLifecycle(dry_run=True)  # Don't modify anything
    state = lifecycle.get_state()
    
    print(json.dumps(state, indent=2))
    return 0


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = argparse.ArgumentParser(
        prog="policy-agent",
        description="Policy enforcement agent for Secure Workspace"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be done without making changes"
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # apply-policy command
    apply_parser = subparsers.add_parser(
        "apply-policy",
        help="Apply a policy from a JSON file"
    )
    apply_parser.add_argument(
        "policy_file",
        help="Path to policy JSON file, or '-' for stdin"
    )
    apply_parser.add_argument(
        "--update",
        action="store_true",
        help="Update existing session instead of starting new one"
    )
    apply_parser.set_defaults(func=cmd_apply_policy)
    
    # reset-baseline command
    reset_parser = subparsers.add_parser(
        "reset-baseline",
        help="Reset system to secure baseline"
    )
    reset_parser.set_defaults(func=cmd_reset_baseline)
    
    # end-session command
    end_parser = subparsers.add_parser(
        "end-session",
        help="End the current session and reset baseline"
    )
    end_parser.set_defaults(func=cmd_end_session)
    
    # status command
    status_parser = subparsers.add_parser(
        "status",
        help="Show current enforcement status"
    )
    status_parser.set_defaults(func=cmd_status)
    
    return parser


def main(args: Optional[list] = None) -> int:
    """Main entry point."""
    parser = create_parser()
    parsed_args = parser.parse_args(args)
    
    if not parsed_args.command:
        parser.print_help()
        return 0
    
    return parsed_args.func(parsed_args)


if __name__ == "__main__":
    sys.exit(main())

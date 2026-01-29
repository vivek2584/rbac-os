"""Policy data models using Pydantic for validation."""

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator


class FolderPermission(str, Enum):
    """Permission levels for folder access."""
    READ = "read"
    WRITE = "write"
    NONE = "none"


class FolderPolicy(BaseModel):
    """Policy for a single folder."""
    path: str = Field(..., description="Absolute path to the folder")
    permission: FolderPermission = Field(..., description="Permission level")

    @field_validator("path")
    @classmethod
    def validate_path(cls, v: str) -> str:
        """Ensure path is absolute and within workspace."""
        if not v.startswith("/workspace"):
            raise ValueError(f"Path must be under /workspace: {v}")
        # Prevent path traversal
        if ".." in v:
            raise ValueError(f"Path traversal not allowed: {v}")
        return v


class InternetPolicy(BaseModel):
    """Policy for internet access."""
    allow: List[str] = Field(default_factory=list, description="Allowed domains")

    @field_validator("allow")
    @classmethod
    def validate_domains(cls, v: List[str]) -> List[str]:
        """Validate domain names."""
        validated = []
        for domain in v:
            # Basic domain validation
            domain = domain.lower().strip()
            if not domain:
                continue
            # Remove protocol if present
            if "://" in domain:
                domain = domain.split("://")[1]
            # Remove path if present
            if "/" in domain:
                domain = domain.split("/")[0]
            validated.append(domain)
        return validated


class Policy(BaseModel):
    """Complete policy for a user session."""
    role: str = Field(..., description="User role name")
    folders: List[FolderPolicy] = Field(
        default_factory=list,
        description="Folder access policies"
    )
    internet: Optional[InternetPolicy] = Field(
        default=None,
        description="Internet access policy"
    )

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        """Ensure role is not empty."""
        if not v or not v.strip():
            raise ValueError("Role cannot be empty")
        return v.strip().lower()

    def get_allowed_domains(self) -> List[str]:
        """Get list of allowed internet domains."""
        if self.internet is None:
            return []
        return self.internet.allow

    def get_folder_permission(self, path: str) -> FolderPermission:
        """Get permission for a specific folder path."""
        for folder in self.folders:
            if folder.path == path:
                return folder.permission
        return FolderPermission.NONE  # Default deny

-- Policy Database Schema for Secure Workspace System
-- This database is accessed ONLY by the Gateway Server, not by the Policy Agent

-- ============================================================================
-- ROLES TABLE
-- ============================================================================
CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Common roles
INSERT INTO roles (name, description) VALUES
    ('admin', 'Full access to all resources'),
    ('developer', 'Read-write access to code, read-only to docs'),
    ('intern', 'Limited read-only access'),
    ('analyst', 'Read access to data and docs'),
    ('guest', 'Minimal access for external users');

-- ============================================================================
-- FOLDER POLICIES TABLE
-- ============================================================================
CREATE TYPE folder_permission AS ENUM ('read', 'write', 'none');

CREATE TABLE folder_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    folder_path VARCHAR(255) NOT NULL,
    permission folder_permission NOT NULL DEFAULT 'none',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    -- Each role can only have one permission per folder
    UNIQUE(role_id, folder_path)
);

-- Folder path must be under /workspace
ALTER TABLE folder_policies 
ADD CONSTRAINT folder_path_workspace_check 
CHECK (folder_path LIKE '/workspace%');

-- Example folder policies
INSERT INTO folder_policies (role_id, folder_path, permission) VALUES
    -- Developer permissions
    ((SELECT id FROM roles WHERE name = 'developer'), '/workspace/code', 'write'),
    ((SELECT id FROM roles WHERE name = 'developer'), '/workspace/docs', 'read'),
    ((SELECT id FROM roles WHERE name = 'developer'), '/workspace/data', 'read'),
    
    -- Intern permissions
    ((SELECT id FROM roles WHERE name = 'intern'), '/workspace/docs', 'read'),
    ((SELECT id FROM roles WHERE name = 'intern'), '/workspace/code', 'none'),
    
    -- Analyst permissions
    ((SELECT id FROM roles WHERE name = 'analyst'), '/workspace/data', 'read'),
    ((SELECT id FROM roles WHERE name = 'analyst'), '/workspace/docs', 'read'),
    
    -- Admin permissions
    ((SELECT id FROM roles WHERE name = 'admin'), '/workspace/code', 'write'),
    ((SELECT id FROM roles WHERE name = 'admin'), '/workspace/docs', 'write'),
    ((SELECT id FROM roles WHERE name = 'admin'), '/workspace/data', 'write'),
    ((SELECT id FROM roles WHERE name = 'admin'), '/workspace/secrets', 'write');

-- ============================================================================
-- INTERNET ALLOWLIST TABLE
-- ============================================================================
CREATE TABLE internet_allowlist (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    domain VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    
    -- Each role can only have one entry per domain
    UNIQUE(role_id, domain)
);

-- Example internet allowlist
INSERT INTO internet_allowlist (role_id, domain) VALUES
    -- Developer domains
    ((SELECT id FROM roles WHERE name = 'developer'), 'github.com'),
    ((SELECT id FROM roles WHERE name = 'developer'), 'stackoverflow.com'),
    ((SELECT id FROM roles WHERE name = 'developer'), 'npmjs.com'),
    ((SELECT id FROM roles WHERE name = 'developer'), 'pypi.org'),
    ((SELECT id FROM roles WHERE name = 'developer'), 'docs.python.org'),
    
    -- Intern domains
    ((SELECT id FROM roles WHERE name = 'intern'), 'google.com'),
    ((SELECT id FROM roles WHERE name = 'intern'), 'stackoverflow.com'),
    
    -- Analyst domains
    ((SELECT id FROM roles WHERE name = 'analyst'), 'google.com'),
    ((SELECT id FROM roles WHERE name = 'analyst'), 'tableau.com'),
    
    -- Admin - full access (empty means all via proxy bypass, or list all needed)
    ((SELECT id FROM roles WHERE name = 'admin'), '*');

-- ============================================================================
-- FEATURE FLAGS TABLE
-- ============================================================================
CREATE TABLE feature_flags (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    flag_name VARCHAR(100) NOT NULL,
    flag_value BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(role_id, flag_name)
);

-- Example feature flags
INSERT INTO feature_flags (role_id, flag_name, flag_value) VALUES
    -- Developer flags
    ((SELECT id FROM roles WHERE name = 'developer'), 'can_use_terminal', true),
    ((SELECT id FROM roles WHERE name = 'developer'), 'can_install_packages', true),
    ((SELECT id FROM roles WHERE name = 'developer'), 'can_use_git', true),
    
    -- Intern flags
    ((SELECT id FROM roles WHERE name = 'intern'), 'can_use_terminal', true),
    ((SELECT id FROM roles WHERE name = 'intern'), 'can_install_packages', false),
    ((SELECT id FROM roles WHERE name = 'intern'), 'can_use_git', false),
    
    -- Analyst flags
    ((SELECT id FROM roles WHERE name = 'analyst'), 'can_use_terminal', false),
    ((SELECT id FROM roles WHERE name = 'analyst'), 'can_export_data', true),
    
    -- Admin flags
    ((SELECT id FROM roles WHERE name = 'admin'), 'can_use_terminal', true),
    ((SELECT id FROM roles WHERE name = 'admin'), 'can_install_packages', true),
    ((SELECT id FROM roles WHERE name = 'admin'), 'can_use_git', true),
    ((SELECT id FROM roles WHERE name = 'admin'), 'can_export_data', true);

-- ============================================================================
-- USERS TABLE (for reference, actual auth is handled by gateway)
-- ============================================================================
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255),
    role_id UUID NOT NULL REFERENCES roles(id),
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Example users
INSERT INTO users (email, name, role_id) VALUES
    ('admin@company.com', 'Admin User', (SELECT id FROM roles WHERE name = 'admin')),
    ('dev@company.com', 'Developer User', (SELECT id FROM roles WHERE name = 'developer')),
    ('intern@company.com', 'Intern User', (SELECT id FROM roles WHERE name = 'intern')),
    ('analyst@company.com', 'Analyst User', (SELECT id FROM roles WHERE name = 'analyst'));

-- ============================================================================
-- AUDIT LOG TABLE
-- ============================================================================
CREATE TABLE policy_audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id),
    action VARCHAR(50) NOT NULL,  -- 'session_start', 'session_end', 'policy_applied', etc.
    role_name VARCHAR(50),
    policy_json JSONB,
    vm_identifier VARCHAR(100),
    ip_address INET,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Index for querying audit logs
CREATE INDEX idx_audit_user ON policy_audit_log(user_id);
CREATE INDEX idx_audit_action ON policy_audit_log(action);
CREATE INDEX idx_audit_created ON policy_audit_log(created_at);

-- ============================================================================
-- HELPER VIEW: Get full policy for a role
-- ============================================================================
CREATE VIEW role_policies AS
SELECT 
    r.id AS role_id,
    r.name AS role_name,
    r.description,
    (
        SELECT json_agg(json_build_object(
            'path', fp.folder_path,
            'permission', fp.permission
        ))
        FROM folder_policies fp
        WHERE fp.role_id = r.id
    ) AS folders,
    (
        SELECT json_build_object(
            'allow', COALESCE(json_agg(ia.domain), '[]'::json)
        )
        FROM internet_allowlist ia
        WHERE ia.role_id = r.id
    ) AS internet,
    (
        SELECT json_object_agg(ff.flag_name, ff.flag_value)
        FROM feature_flags ff
        WHERE ff.role_id = r.id
    ) AS feature_flags
FROM roles r
WHERE r.is_active = true;

-- ============================================================================
-- HELPER FUNCTION: Get policy JSON for a user
-- ============================================================================
CREATE OR REPLACE FUNCTION get_user_policy(user_email VARCHAR)
RETURNS JSONB AS $$
DECLARE
    result JSONB;
BEGIN
    SELECT json_build_object(
        'role', rp.role_name,
        'folders', COALESCE(rp.folders, '[]'::json),
        'internet', COALESCE(rp.internet, '{"allow": []}'::json),
        'feature_flags', COALESCE(rp.feature_flags, '{}'::json)
    )::jsonb INTO result
    FROM users u
    JOIN role_policies rp ON rp.role_id = u.role_id
    WHERE u.email = user_email AND u.is_active = true;
    
    RETURN result;
END;
$$ LANGUAGE plpgsql;

-- Usage: SELECT get_user_policy('dev@company.com');

-- ============================================================================
-- INDEXES FOR PERFORMANCE
-- ============================================================================
CREATE INDEX idx_folder_policies_role ON folder_policies(role_id);
CREATE INDEX idx_internet_allowlist_role ON internet_allowlist(role_id);
CREATE INDEX idx_feature_flags_role ON feature_flags(role_id);
CREATE INDEX idx_users_role ON users(role_id);
CREATE INDEX idx_users_email ON users(email);

-- ============================================================================
-- UPDATED_AT TRIGGER
-- ============================================================================
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER roles_updated_at
    BEFORE UPDATE ON roles
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER folder_policies_updated_at
    BEFORE UPDATE ON folder_policies
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER feature_flags_updated_at
    BEFORE UPDATE ON feature_flags
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at();

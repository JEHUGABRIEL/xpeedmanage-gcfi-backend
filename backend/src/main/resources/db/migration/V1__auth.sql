CREATE TABLE companies (
    id uuid PRIMARY KEY,
    code varchar(63) NOT NULL UNIQUE,
    name varchar(160) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE accounts (
    id uuid PRIMARY KEY,
    company_id uuid NOT NULL REFERENCES companies (id),
    email varchar(254) NOT NULL,
    display_name varchar(120) NOT NULL,
    role varchar(20) NOT NULL CHECK (role IN ('OWNER', 'MANAGER', 'CASHIER', 'RESELLER')),
    password_hash varchar(100) NOT NULL,
    active boolean NOT NULL DEFAULT true,
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    locked_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (company_id, id),
    UNIQUE (company_id, email)
);

CREATE TABLE auth_invitations (
    id uuid PRIMARY KEY,
    company_id uuid NOT NULL REFERENCES companies (id),
    created_by uuid NOT NULL,
    email varchar(254) NOT NULL,
    role varchar(20) NOT NULL CHECK (role IN ('OWNER', 'MANAGER', 'CASHIER', 'RESELLER')),
    token_hash char(64) NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (company_id, created_by) REFERENCES accounts (company_id, id)
);

CREATE TABLE auth_sessions (
    id uuid PRIMARY KEY,
    company_id uuid NOT NULL REFERENCES companies (id),
    account_id uuid NOT NULL,
    token_hash char(64) NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (company_id, account_id) REFERENCES accounts (company_id, id)
);

CREATE TABLE audit_logs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id uuid NOT NULL REFERENCES companies (id),
    account_id uuid NOT NULL,
    action varchar(40) NOT NULL,
    target_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (company_id, account_id) REFERENCES accounts (company_id, id)
);

CREATE INDEX audit_logs_company_created_idx ON audit_logs (company_id, created_at);

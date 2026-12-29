CREATE TABLE auth_signup_links (
    email varchar(254) PRIMARY KEY,
    token_hash char(64) NOT NULL UNIQUE,
    issued_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    company_id uuid REFERENCES companies (id),
    CHECK ((used_at IS NULL) = (company_id IS NULL))
);

CREATE TABLE auth_reset_links (
    company_id uuid NOT NULL REFERENCES companies (id),
    account_id uuid NOT NULL,
    token_hash char(64) NOT NULL UNIQUE,
    issued_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    PRIMARY KEY (company_id, account_id),
    FOREIGN KEY (company_id, account_id) REFERENCES accounts (company_id, id)
);

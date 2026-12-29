ALTER TABLE auth_signup_links
    ALTER COLUMN token_hash DROP NOT NULL,
    ADD COLUMN challenge_id uuid UNIQUE,
    ADD COLUMN otp_hash char(64),
    ADD COLUMN company_name varchar(160),
    ADD COLUMN display_name varchar(120),
    ADD COLUMN password_hash varchar(100),
    ADD COLUMN failed_attempts smallint NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    ADD CONSTRAINT signup_link_challenge_type CHECK (
        (challenge_id IS NULL AND token_hash IS NOT NULL
            AND otp_hash IS NULL AND company_name IS NULL AND display_name IS NULL AND password_hash IS NULL)
        OR
        (challenge_id IS NOT NULL AND token_hash IS NULL AND (
            (used_at IS NULL AND otp_hash IS NOT NULL
                AND company_name IS NOT NULL AND display_name IS NOT NULL AND password_hash IS NOT NULL)
            OR (used_at IS NOT NULL AND otp_hash IS NULL
                AND company_name IS NULL AND display_name IS NULL AND password_hash IS NULL)
        ))
    );

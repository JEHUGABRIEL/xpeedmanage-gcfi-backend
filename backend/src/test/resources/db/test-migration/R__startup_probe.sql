CREATE TABLE IF NOT EXISTS startup_probe (
    marker text PRIMARY KEY
);

INSERT INTO startup_probe (marker) VALUES ('flyway-ready') ON CONFLICT (marker) DO NOTHING;

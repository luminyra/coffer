CREATE TABLE credentials (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    creator text NOT NULL,
    registration_id text NOT NULL,
    fingerprint bytea NOT NULL,
    current_version bigint NOT NULL DEFAULT 1,
    disabled_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    UNIQUE (tenant, creator, registration_id)
);
CREATE TABLE credential_versions (
    credential uuid NOT NULL REFERENCES credentials(id),
    version bigint NOT NULL CHECK (version > 0),
    ciphertext text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (credential, version)
);
CREATE TABLE operations (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    actor text NOT NULL,
    grant_id uuid NOT NULL,
    decision_id uuid NOT NULL,
    request_id text NOT NULL,
    credential uuid NOT NULL,
    version bigint NOT NULL,
    repository text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','success','failed','unknown')),
    started_at timestamptz NOT NULL DEFAULT now(),
    upstream_id text,
    result jsonb,
    UNIQUE (tenant,actor,request_id),
    FOREIGN KEY (credential,version) REFERENCES credential_versions
);

CREATE TABLE approvals (
    id uuid PRIMARY KEY,
    grant_id uuid NOT NULL,
    grant_version bigint NOT NULL,
    actor text NOT NULL,
    approver text NOT NULL,
    credential uuid NOT NULL REFERENCES credentials,
    repository text NOT NULL,
    request_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    UNIQUE (grant_id,request_id)
);
CREATE TABLE operation_reviews (
    operation_id uuid PRIMARY KEY REFERENCES operations(id),
    reviewer text NOT NULL,
    finding text NOT NULL CHECK (finding IN ('observed','absent')),
    evidence_ref text NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX operations_uncertain ON operations(tenant,credential,started_at)
    WHERE state IN ('unknown','pending');

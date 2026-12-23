-- tenant is app/org/<id> or app/user/<id>. Every query names it.
CREATE TABLE credentials (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    name text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    provider text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('token')),
    creator text NOT NULL,
    registration_id text NOT NULL,
    fingerprint bytea NOT NULL,
    current_version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    disabled_at timestamptz,
    UNIQUE (tenant, name),
    UNIQUE (tenant, creator, registration_id)
);
-- A destroyed version keeps its row and number, without the secret.
CREATE TABLE credential_versions (
    credential uuid NOT NULL REFERENCES credentials,
    version bigint NOT NULL CHECK (version > 0),
    ciphertext text,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    destroyed_at timestamptz,
    PRIMARY KEY (credential, version),
    CHECK ((ciphertext IS NULL) = (destroyed_at IS NOT NULL))
);
ALTER TABLE credentials ADD FOREIGN KEY (id, current_version)
    REFERENCES credential_versions DEFERRABLE INITIALLY DEFERRED;

-- A grant does not change after it is made, except once, to be revoked.
-- constraints maps each scope parameter to [{"value", "label"}].
CREATE TABLE grants (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    subject text NOT NULL,
    subject_name text NOT NULL,
    grantor text NOT NULL,
    request_id text NOT NULL,
    request_digest bytea NOT NULL,
    credential uuid NOT NULL REFERENCES credentials,
    action text NOT NULL,
    action_version bigint NOT NULL,
    constraints jsonb NOT NULL,
    approval boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL CHECK (expires_at <= created_at + interval '91 days'),
    revoked_at timestamptz,
    revoked_by text,
    UNIQUE (tenant, grantor, request_id),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE INDEX grants_subject ON grants (tenant, subject, action) WHERE revoked_at IS NULL;
CREATE INDEX grants_list ON grants (tenant, id DESC);

-- digest covers action, version, credential and parameters. params goes
-- after its retention period and result, which is sealed, after its own.
CREATE TABLE invocations (
    id uuid PRIMARY KEY,
    tenant text NOT NULL,
    actor text NOT NULL,
    actor_name text NOT NULL,
    request_id text NOT NULL,
    action text NOT NULL,
    action_version bigint NOT NULL,
    effect text NOT NULL CHECK (effect IN ('read', 'write')),
    credential uuid NOT NULL REFERENCES credentials,
    version bigint NOT NULL,
    grant_id uuid NOT NULL REFERENCES grants,
    grantor text NOT NULL,
    params jsonb,
    digest text NOT NULL,
    state text NOT NULL CHECK (state IN ('waiting', 'approved', 'denied', 'pending', 'success', 'failed', 'unknown')),
    reason text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    status integer,
    upstream_id text NOT NULL DEFAULT '',
    result text,
    result_expires_at timestamptz,
    UNIQUE (tenant, actor, request_id),
    FOREIGN KEY (credential, version) REFERENCES credential_versions,
    CHECK (params IS NOT NULL OR state NOT IN ('pending')),
    CHECK (result IS NULL OR state = 'success' AND result_expires_at IS NOT NULL)
);
CREATE INDEX invocations_list ON invocations (tenant, id DESC);
CREATE INDEX invocations_open ON invocations (tenant, actor) WHERE state IN ('waiting', 'approved');
CREATE INDEX invocations_pending ON invocations (started_at) WHERE state = 'pending';
CREATE INDEX invocations_results ON invocations (result_expires_at) WHERE result IS NOT NULL;
CREATE INDEX invocations_params ON invocations (created_at) WHERE params IS NOT NULL;

-- One row per invocation that needed approval: the latest request for it.
CREATE TABLE approvals (
    invocation uuid PRIMARY KEY REFERENCES invocations,
    requested_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    decision text CHECK (decision IN ('approved', 'denied')),
    decided_by text,
    decided_at timestamptz,
    CHECK ((decision IS NULL) = (decided_by IS NULL) AND (decision IS NULL) = (decided_at IS NULL))
);
CREATE TABLE invocation_reviews (
    invocation uuid PRIMARY KEY REFERENCES invocations,
    reviewer text NOT NULL,
    finding text NOT NULL CHECK (finding IN ('observed', 'absent')),
    evidence_ref text NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT now()
);

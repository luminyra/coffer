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
    -- The user who owns the actor, a machine; empty without one.
    actor_owner text NOT NULL DEFAULT '',
    request_id text NOT NULL,
    action text NOT NULL,
    action_version bigint NOT NULL,
    effect text NOT NULL CHECK (effect IN ('read', 'write')),
    credential uuid NOT NULL REFERENCES credentials,
    version bigint NOT NULL,
    -- Null once ward deleted whom the grant was for.
    grant_id uuid REFERENCES grants ON DELETE SET NULL,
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
CREATE INDEX invocations_grant ON invocations (grant_id);
CREATE INDEX invocations_open ON invocations (tenant, actor) WHERE state IN ('waiting', 'approved');
CREATE INDEX invocations_pending ON invocations (started_at) WHERE state = 'pending';
CREATE INDEX invocations_results ON invocations (result_expires_at) WHERE result IS NOT NULL;
CREATE INDEX invocations_params ON invocations (created_at) WHERE params IS NOT NULL;

-- One row per invocation that needed approval: the latest request for it.
CREATE TABLE approvals (
    invocation uuid PRIMARY KEY REFERENCES invocations ON DELETE CASCADE,
    requested_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    decision text CHECK (decision IN ('approved', 'denied')),
    decided_by text,
    decided_at timestamptz,
    -- When coffer noticed that expires_at had passed, which it tells others.
    lapsed_at timestamptz,
    CHECK ((decision IS NULL) = (decided_by IS NULL) AND (decision IS NULL) = (decided_at IS NULL))
);
CREATE INDEX approvals_lapsing ON approvals (expires_at) WHERE lapsed_at IS NULL;
CREATE TABLE invocation_reviews (
    invocation uuid PRIMARY KEY REFERENCES invocations,
    reviewer text NOT NULL,
    finding text NOT NULL CHECK (finding IN ('observed', 'absent')),
    evidence_ref text NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT now()
);

-- The users and machines that ward deleted, for good. Nothing is granted to
-- them, or by them, any more.
CREATE TABLE deleted_principals (
    app_id text NOT NULL,
    id text NOT NULL,
    deleted_at timestamptz NOT NULL,
    PRIMARY KEY (app_id, id)
);

-- The events for NATS, github.com/luminyra/dove/outbox's Schema with
-- coffer_events for dove_outbox.
CREATE TABLE IF NOT EXISTS coffer_events_lanes (lane INTEGER PRIMARY KEY, owner VARCHAR(64) NULL, expires BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS coffer_events (seq BIGSERIAL PRIMARY KEY, lane INTEGER NOT NULL, key_hash CHAR(64) NOT NULL DEFAULT '', envelope BYTEA NOT NULL, sent BIGINT NULL, attempts INTEGER NOT NULL DEFAULT 0, retry_at BIGINT NOT NULL DEFAULT 0, last_error TEXT NULL, dead BIGINT NULL);
CREATE INDEX IF NOT EXISTS coffer_events_unsent ON coffer_events(lane,seq) WHERE sent IS NULL AND dead IS NULL;
CREATE INDEX IF NOT EXISTS coffer_events_sent ON coffer_events(sent);
CREATE TABLE IF NOT EXISTS coffer_events_dedup (claim_key CHAR(64) PRIMARY KEY, owner VARCHAR(64) NOT NULL, done INTEGER NOT NULL, expires BIGINT NOT NULL);

-- The webhooks queue, github.com/luminyra/hail's Schema("coffer_webhooks").
CREATE TABLE IF NOT EXISTS coffer_webhooks (
	seq        BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	id         TEXT        NOT NULL,
	tenant     TEXT        NOT NULL,
	order_key  TEXT        NULL,
	event_type TEXT        NOT NULL DEFAULT '',
	headers    JSONB       NOT NULL DEFAULT '{}',
	payload    BYTEA       NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	attempts   INTEGER     NOT NULL DEFAULT 0,
	due_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
	last_error TEXT        NULL,
	-- A failed dead-letter write, retried without sending the event again.
	dead_letter_pending BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS coffer_webhooks_due ON coffer_webhooks (tenant, due_at, seq);
CREATE INDEX IF NOT EXISTS coffer_webhooks_key ON coffer_webhooks (tenant, order_key, seq);
CREATE TABLE IF NOT EXISTS coffer_webhooks_leases (
	tenant     TEXT        PRIMARY KEY,
	owner      TEXT        NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	strikes    INTEGER     NOT NULL DEFAULT 0
);

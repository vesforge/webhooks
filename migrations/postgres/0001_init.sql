CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id                         VARCHAR(64) PRIMARY KEY,
    url                        TEXT NOT NULL,
    secret                     TEXT NOT NULL,
    previous_secret            TEXT NOT NULL DEFAULT '',
    previous_secret_expires_at TIMESTAMPTZ NULL,
    event_types                JSONB NOT NULL DEFAULT '[]'::jsonb,
    status                     VARCHAR(32) NOT NULL DEFAULT 'active',
    consecutive_failures       INTEGER NOT NULL DEFAULT 0,
    circuit_state              VARCHAR(32) NOT NULL DEFAULT 'closed',
    circuit_open_until         TIMESTAMPTZ NULL,
    disabled_at                TIMESTAMPTZ NULL,
    disabled_reason            TEXT NOT NULL DEFAULT '',
    metadata                   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_status
    ON webhook_endpoints (status);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id           VARCHAR(64) PRIMARY KEY,
    endpoint_id  VARCHAR(64) NOT NULL,
    event_type   VARCHAR(255) NOT NULL,
    payload      BYTEA NOT NULL,
    headers      JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       VARCHAR(32) NOT NULL DEFAULT 'pending',
    attempts     INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_until TIMESTAMPTZ NULL,
    locked_by    VARCHAR(128) NOT NULL DEFAULT '',
    last_error   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_pending
    ON webhook_deliveries (status, available_at, id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_processing
    ON webhook_deliveries (status, locked_until, id)
    WHERE status = 'processing';

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_delivered
    ON webhook_deliveries (status, delivered_at)
    WHERE status = 'delivered';

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_endpoint
    ON webhook_deliveries (endpoint_id, status, created_at, id);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status_created
    ON webhook_deliveries (status, created_at, id);

CREATE TABLE IF NOT EXISTS webhook_delivery_attempts (
    id             VARCHAR(64) PRIMARY KEY,
    delivery_id    VARCHAR(64) NOT NULL,
    endpoint_id    VARCHAR(64) NOT NULL,
    attempt_number INTEGER NOT NULL,
    status_code    INTEGER NOT NULL DEFAULT 0,
    response_body  TEXT NOT NULL DEFAULT '',
    error_message  TEXT NOT NULL DEFAULT '',
    duration_ms    BIGINT NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_delivery_attempts_delivery
    ON webhook_delivery_attempts (delivery_id, created_at, attempt_number, id);

CREATE TABLE IF NOT EXISTS webhook_inbound_events (
    source      VARCHAR(128) NOT NULL,
    event_id    VARCHAR(255) NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (source, event_id)
);

CREATE INDEX IF NOT EXISTS idx_webhook_inbound_events_expires
    ON webhook_inbound_events (expires_at);

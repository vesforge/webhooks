CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id                         VARCHAR(64) NOT NULL PRIMARY KEY,
    url                        TEXT NOT NULL,
    secret                     TEXT NOT NULL,
    previous_secret            TEXT NOT NULL,
    previous_secret_expires_at DATETIME(6) NULL,
    event_types                JSON NOT NULL,
    status                     VARCHAR(32) NOT NULL DEFAULT 'active',
    consecutive_failures       INT NOT NULL DEFAULT 0,
    circuit_state              VARCHAR(32) NOT NULL DEFAULT 'closed',
    circuit_open_until         DATETIME(6) NULL,
    disabled_at                DATETIME(6) NULL,
    disabled_reason            TEXT NOT NULL,
    metadata                   JSON NOT NULL,
    created_at                 DATETIME(6) NOT NULL,
    updated_at                 DATETIME(6) NOT NULL,
    INDEX idx_webhook_endpoints_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id           VARCHAR(64) NOT NULL PRIMARY KEY,
    endpoint_id  VARCHAR(64) NOT NULL,
    event_type   VARCHAR(255) NOT NULL,
    payload      LONGBLOB NOT NULL,
    headers      JSON NOT NULL,
    status       VARCHAR(32) NOT NULL DEFAULT 'pending',
    attempts     INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    available_at DATETIME(6) NOT NULL,
    locked_until DATETIME(6) NULL,
    locked_by    VARCHAR(128) NOT NULL DEFAULT '',
    last_error   TEXT NOT NULL,
    created_at   DATETIME(6) NOT NULL,
    delivered_at DATETIME(6) NULL,
    INDEX idx_webhook_deliveries_pending (status, available_at, id),
    INDEX idx_webhook_deliveries_processing (status, locked_until, id),
    INDEX idx_webhook_deliveries_delivered (status, delivered_at),
    INDEX idx_webhook_deliveries_endpoint (endpoint_id, status, created_at, id),
    INDEX idx_webhook_deliveries_status_created (status, created_at, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webhook_delivery_attempts (
    id             VARCHAR(64) NOT NULL PRIMARY KEY,
    delivery_id    VARCHAR(64) NOT NULL,
    endpoint_id    VARCHAR(64) NOT NULL,
    attempt_number INT NOT NULL,
    status_code    INT NOT NULL DEFAULT 0,
    response_body  TEXT NOT NULL,
    error_message  TEXT NOT NULL,
    duration_ms    BIGINT NOT NULL DEFAULT 0,
    created_at     DATETIME(6) NOT NULL,
    INDEX idx_webhook_delivery_attempts_delivery (delivery_id, created_at, attempt_number, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webhook_inbound_events (
    source      VARCHAR(128) NOT NULL,
    event_id    VARCHAR(255) NOT NULL,
    received_at DATETIME(6) NOT NULL,
    expires_at  DATETIME(6) NOT NULL,
    PRIMARY KEY (source, event_id),
    INDEX idx_webhook_inbound_events_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

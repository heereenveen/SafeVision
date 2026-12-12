CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    is_tainted INTEGER NOT NULL DEFAULT 0,
    highest_risk_level TEXT NOT NULL DEFAULT 'PUBLIC'
        CHECK (highest_risk_level IN ('PUBLIC', 'INTERNAL', 'RESTRICTED')),
    history_policy TEXT NOT NULL DEFAULT 'STICKY_LOCAL'
        CHECK (history_policy IN ('STICKY_LOCAL', 'SANITIZE_HISTORY'))
);

CREATE TABLE IF NOT EXISTS requests_log (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('PUBLIC', 'INTERNAL', 'RESTRICTED')),
    route_taken TEXT NOT NULL CHECK (route_taken IN ('CLOUD_DIRECT', 'LOCAL_ONLY', 'SPLIT_EXECUTION')),
    provider_used TEXT NOT NULL,
    model_used TEXT NOT NULL,
    fallback_used INTEGER NOT NULL DEFAULT 0,
    sanitized_preview TEXT,
    classification_ms INTEGER NOT NULL,
    inference_ms INTEGER NOT NULL,
    prompt_tokens INTEGER DEFAULT 0,
    completion_tokens INTEGER DEFAULT 0,
    estimated_cost_usd REAL DEFAULT 0.0,
    estimated_saved_usd REAL DEFAULT 0.0,
    status_code INTEGER NOT NULL DEFAULT 200,
    error_code TEXT,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_session ON requests_log(session_id);
CREATE INDEX IF NOT EXISTS idx_requests_route ON requests_log(route_taken);

CREATE TABLE IF NOT EXISTS pii_detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    detector_source TEXT NOT NULL CHECK (detector_source IN ('REGEX', 'ENTROPY', 'NER', 'SEMANTIC')),
    confidence REAL NOT NULL,
    action_taken TEXT NOT NULL CHECK (action_taken IN ('MASKED', 'ROUTED_LOCAL', 'ALLOWED')),
    FOREIGN KEY (request_id) REFERENCES requests_log(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_detections_request ON pii_detections(request_id);
CREATE INDEX IF NOT EXISTS idx_detections_type ON pii_detections(entity_type);

CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    detector_type TEXT NOT NULL CHECK (detector_type IN ('BUILTIN', 'CUSTOM_REGEX', 'KEYWORD_LIST')),
    pattern TEXT,
    min_confidence REAL NOT NULL DEFAULT 0.70,
    risk_level TEXT NOT NULL CHECK (risk_level IN ('PUBLIC', 'INTERNAL', 'RESTRICTED')),
    action TEXT NOT NULL CHECK (action IN ('ALLOW', 'SPLIT_EXECUTION', 'LOCAL_ONLY')),
    is_system INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    lookup_hmac TEXT NOT NULL,
    placeholder TEXT NOT NULL,
    encrypted_value BLOB NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(session_id, lookup_hmac),
    UNIQUE(session_id, placeholder),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vault_expires ON vault_sessions(expires_at);

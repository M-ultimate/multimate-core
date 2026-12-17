-- M-Ultimate v0.1 schema. Non-destructive migrations only; see docs/spec.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------- tenancy
CREATE TABLE organization (
    id          uuid PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE site (
    id          uuid PRIMARY KEY,
    org_id      uuid NOT NULL REFERENCES organization(id),
    parent_id   uuid REFERENCES site(id),
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, parent_id, name)
);

-- ---------------------------------------------------------------- identity / RBAC
CREATE TABLE app_user (
    id                uuid PRIMARY KEY,
    org_id            uuid NOT NULL REFERENCES organization(id),
    username          text NOT NULL UNIQUE,
    password_hash     text NOT NULL,           -- argon2id PHC string
    totp_secret_enc   bytea,                   -- encrypted with the server data key (M3)
    disabled          boolean NOT NULL DEFAULT false,
    created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE role (
    name        text PRIMARY KEY,
    description text NOT NULL
);

CREATE TABLE role_permission (
    role        text NOT NULL REFERENCES role(name),
    permission  text NOT NULL,
    PRIMARY KEY (role, permission)
);

CREATE TABLE user_role (
    user_id  uuid NOT NULL REFERENCES app_user(id),
    role     text NOT NULL REFERENCES role(name),
    site_id  uuid REFERENCES site(id),           -- NULL = whole organization
    UNIQUE NULLS NOT DISTINCT (user_id, role, site_id)
);

CREATE TABLE api_session (
    token_hash  bytea PRIMARY KEY,              -- SHA-256 of the bearer token
    user_id     uuid NOT NULL REFERENCES app_user(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz
);
CREATE INDEX api_session_user ON api_session(user_id);

-- ---------------------------------------------------------------- assets
CREATE TYPE asset_kind AS ENUM (
    'server', 'workstation', 'virtual_machine', 'container_host',
    'router', 'switch', 'firewall', 'access_point', 'other_network', 'other'
);
CREATE TYPE asset_lifecycle AS ENUM ('discovered', 'active', 'maintenance', 'retired');
CREATE TYPE asset_source AS ENUM ('agent', 'collector', 'manual');

CREATE TABLE asset (
    id           uuid PRIMARY KEY,
    org_id       uuid NOT NULL REFERENCES organization(id),
    kind         asset_kind NOT NULL,
    name         text NOT NULL,
    hostname     text,
    site_id      uuid REFERENCES site(id),
    owner_id     uuid REFERENCES app_user(id),
    criticality  smallint NOT NULL DEFAULT 2 CHECK (criticality BETWEEN 0 AND 4),
    lifecycle    asset_lifecycle NOT NULL DEFAULT 'discovered',
    source       asset_source NOT NULL,
    attributes   jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen   timestamptz NOT NULL DEFAULT now(),
    last_seen    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX asset_org_kind ON asset(org_id, kind);
CREATE INDEX asset_name_search ON asset USING gin (to_tsvector('simple', name || ' ' || coalesce(hostname, '')));

CREATE TABLE asset_identifier (
    asset_id  uuid NOT NULL REFERENCES asset(id),
    kind      text NOT NULL CHECK (kind IN ('mac', 'serial', 'machine_id', 'sys_name')),
    value     text NOT NULL,
    PRIMARY KEY (kind, value)
);
CREATE INDEX asset_identifier_asset ON asset_identifier(asset_id);

CREATE TABLE asset_relation (
    src          uuid NOT NULL REFERENCES asset(id),
    dst          uuid NOT NULL REFERENCES asset(id),
    kind         text NOT NULL CHECK (kind IN ('connected_to', 'runs_on', 'depends_on')),
    source       text NOT NULL,
    observed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (src, dst, kind)
);

CREATE TABLE network_interface (
    asset_id   uuid NOT NULL REFERENCES asset(id),
    if_index   integer NOT NULL,
    name       text NOT NULL,
    mac        text,
    speed_bps  bigint,
    admin_up   boolean,
    oper_up    boolean,
    vlan_id    integer,
    addresses  text[] NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, if_index)
);

-- ---------------------------------------------------------------- agents
CREATE TYPE component_kind AS ENUM ('agent', 'collector');
CREATE TYPE component_status AS ENUM ('active', 'revoked');

CREATE TABLE enrollment_token (
    id          uuid PRIMARY KEY,
    token_hash  bytea NOT NULL UNIQUE,
    component   component_kind NOT NULL,
    site_id     uuid REFERENCES site(id),
    created_by  uuid NOT NULL REFERENCES app_user(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    used_by     uuid
);

CREATE TABLE agent (
    id              uuid PRIMARY KEY,           -- certificate Common Name
    kind            component_kind NOT NULL,
    asset_id        uuid NOT NULL REFERENCES asset(id),
    version         text,
    status          component_status NOT NULL DEFAULT 'active',
    cert_serial     text NOT NULL,
    cert_not_after  timestamptz NOT NULL,
    enrolled_at     timestamptz NOT NULL DEFAULT now(),
    last_heartbeat  timestamptz,
    revoked_at      timestamptz,
    revoke_reason   text
);

-- Serials of every revoked certificate (checked on each mTLS request).
CREATE TABLE revoked_certificate (
    serial      text PRIMARY KEY,
    revoked_at  timestamptz NOT NULL DEFAULT now(),
    reason      text NOT NULL
);

-- ---------------------------------------------------------------- telemetry
CREATE TABLE metric (
    time      timestamptz NOT NULL,
    asset_id  uuid NOT NULL,
    name      text NOT NULL,
    labels    jsonb NOT NULL DEFAULT '{}'::jsonb,
    value     double precision NOT NULL
);
CREATE INDEX metric_asset_name_time ON metric(asset_id, name, time DESC);

CREATE TABLE log_event (
    time      timestamptz NOT NULL,
    asset_id  uuid,
    source    text NOT NULL,
    severity  smallint NOT NULL,
    message   text NOT NULL,
    attrs     jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX log_event_asset_time ON log_event(asset_id, time DESC);

-- Turn telemetry tables into hypertables when TimescaleDB is installed.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'timescaledb') THEN
        CREATE EXTENSION IF NOT EXISTS timescaledb;
        PERFORM create_hypertable('metric', 'time', if_not_exists => true);
        PERFORM create_hypertable('log_event', 'time', if_not_exists => true);
    END IF;
END $$;

-- ---------------------------------------------------------------- configuration
CREATE TABLE config_snapshot (
    id        uuid PRIMARY KEY,
    asset_id  uuid NOT NULL REFERENCES asset(id),
    taken_at  timestamptz NOT NULL,
    sha256    text NOT NULL,                    -- blob path = configs/<sha[0:2]>/<sha>
    method    text NOT NULL,
    taken_by  text NOT NULL,                    -- collector:<id> | user:<id>
    changed   boolean NOT NULL
);
CREATE INDEX config_snapshot_asset_time ON config_snapshot(asset_id, taken_at DESC);

-- ---------------------------------------------------------------- alerts & incidents
CREATE TABLE alert_rule (
    id          uuid PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    metric      text NOT NULL,
    comparator  text NOT NULL CHECK (comparator IN ('>', '>=', '<', '<=')),
    threshold   double precision NOT NULL,
    for_seconds integer NOT NULL DEFAULT 60,
    enabled     boolean NOT NULL DEFAULT true
);

CREATE TABLE alert (
    id         uuid PRIMARY KEY,
    rule_id    uuid NOT NULL REFERENCES alert_rule(id),
    asset_id   uuid NOT NULL REFERENCES asset(id),
    state      text NOT NULL CHECK (state IN ('open', 'closed')),
    opened_at  timestamptz NOT NULL DEFAULT now(),
    closed_at  timestamptz
);
CREATE UNIQUE INDEX alert_one_open ON alert(rule_id, asset_id) WHERE state = 'open';

CREATE TABLE incident (
    id           uuid PRIMARY KEY,
    title        text NOT NULL,
    severity     text NOT NULL CHECK (severity IN ('sev1', 'sev2', 'sev3', 'sev4')),
    status       text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'resolved', 'closed')),
    assignee_id  uuid REFERENCES app_user(id),
    created_by   uuid NOT NULL REFERENCES app_user(id),
    created_at   timestamptz NOT NULL DEFAULT now(),
    resolved_at  timestamptz
);

CREATE TABLE incident_alert (
    incident_id uuid NOT NULL REFERENCES incident(id),
    alert_id    uuid NOT NULL REFERENCES alert(id),
    PRIMARY KEY (incident_id, alert_id)
);

-- ---------------------------------------------------------------- actions
CREATE TABLE action_request (
    id              uuid PRIMARY KEY,
    action          text NOT NULL,
    target_asset    uuid NOT NULL REFERENCES asset(id),
    params          jsonb NOT NULL DEFAULT '{}'::jsonb,
    justification   text NOT NULL,
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN
                    ('pending', 'approved', 'rejected', 'running', 'succeeded', 'failed', 'timed_out')),
    requested_by    uuid NOT NULL REFERENCES app_user(id),
    approved_by     uuid REFERENCES app_user(id),
    result          text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    decided_at      timestamptz,
    finished_at     timestamptz,
    CHECK (approved_by IS NULL OR approved_by <> requested_by)
);
CREATE INDEX action_request_queue ON action_request(target_asset, status);

-- ---------------------------------------------------------------- plugins
CREATE TABLE plugin_install (
    plugin_id            text NOT NULL,
    version              text NOT NULL,
    publisher            text NOT NULL,
    sha256               text NOT NULL,
    state                text NOT NULL CHECK (state IN ('installed', 'configured', 'active', 'disabled', 'failed')),
    granted_permissions  text[] NOT NULL DEFAULT '{}',
    installed_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (plugin_id, version)
);

-- ---------------------------------------------------------------- events & audit
CREATE TABLE outbox (
    id            uuid PRIMARY KEY,
    topic         text NOT NULL,
    payload       jsonb NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    published_at  timestamptz
);
CREATE INDEX outbox_pending ON outbox(created_at) WHERE published_at IS NULL;

CREATE TABLE idempotency_key (
    key          text NOT NULL,
    user_id      uuid NOT NULL,
    request_hash bytea NOT NULL,
    response     jsonb NOT NULL,
    status       smallint NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, key)
);

CREATE TABLE audit_log (
    seq        bigint PRIMARY KEY,
    ts         text NOT NULL,                   -- exact string that was hashed
    actor      text NOT NULL,
    action     text NOT NULL,
    target     text,
    outcome    text NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    details    jsonb NOT NULL,
    prev_hash  bytea NOT NULL,
    hash       bytea NOT NULL UNIQUE
);

-- Append-only: refuse UPDATE and DELETE even for the table owner.
CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- ---------------------------------------------------------------- seed: roles
INSERT INTO role (name, description) VALUES
    ('viewer',         'Read-only access to inventory, topology, metrics'),
    ('operator',       'Requests predefined actions, manages incidents'),
    ('network-admin',  'Network targets, config backups, approves network actions'),
    ('system-admin',   'Agents, enrollment, approves system actions'),
    ('security-admin', 'Revocation, alert rules, approves any action'),
    ('auditor',        'Reads and verifies the audit log'),
    ('owner',          'Everything, including users and roles');

INSERT INTO role_permission (role, permission)
SELECT r, p FROM (VALUES
    ('viewer', 'asset.read'), ('viewer', 'topology.read'), ('viewer', 'metric.read'),
    ('viewer', 'alert.read'), ('viewer', 'incident.read'), ('viewer', 'config.read'),
    ('operator', 'asset.read'), ('operator', 'topology.read'), ('operator', 'metric.read'),
    ('operator', 'alert.read'), ('operator', 'incident.read'), ('operator', 'incident.write'),
    ('operator', 'action.request'), ('operator', 'action.read'), ('operator', 'config.read'),
    ('network-admin', 'asset.read'), ('network-admin', 'asset.write'), ('network-admin', 'topology.read'),
    ('network-admin', 'config.read'), ('network-admin', 'config.backup'), ('network-admin', 'action.request'),
    ('network-admin', 'action.read'), ('network-admin', 'action.approve'), ('network-admin', 'metric.read'),
    ('system-admin', 'asset.read'), ('system-admin', 'asset.write'), ('system-admin', 'agent.read'),
    ('system-admin', 'enrollment.create'), ('system-admin', 'action.request'), ('system-admin', 'action.read'),
    ('system-admin', 'action.approve'), ('system-admin', 'metric.read'), ('system-admin', 'topology.read'),
    ('security-admin', 'asset.read'), ('security-admin', 'agent.read'), ('security-admin', 'agent.revoke'),
    ('security-admin', 'alert.read'), ('security-admin', 'alert.write'), ('security-admin', 'action.read'),
    ('security-admin', 'action.approve'), ('security-admin', 'audit.read'), ('security-admin', 'plugin.read'),
    ('auditor', 'audit.read'), ('auditor', 'audit.verify'), ('auditor', 'asset.read'), ('auditor', 'action.read'),
    ('owner', '*')
) AS t(r, p);

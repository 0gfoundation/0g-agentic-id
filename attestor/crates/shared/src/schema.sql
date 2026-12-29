-- Attestor v0 bootstrap schema.
-- Executed on api/worker/indexer startup; safe to re-run.

CREATE TABLE IF NOT EXISTS deployments (
    seal_id                  BYTEA PRIMARY KEY,
    agent_seal_addr          BYTEA NOT NULL,
    owner                    BYTEA NOT NULL,
    agent_id                 TEXT,           -- U256 decimal string, NULL until mint confirmed

    agent_uri                TEXT  NOT NULL DEFAULT '',
    agent_card               JSONB NOT NULL DEFAULT '{}'::jsonb,
    i_data                   JSONB NOT NULL DEFAULT '[]'::jsonb,

    phase                    TEXT  NOT NULL DEFAULT 'pending',
    storage_stage            JSONB NOT NULL DEFAULT '{"state":"not_started"}'::jsonb,
    mint_stage               JSONB NOT NULL DEFAULT '{"state":"not_started"}'::jsonb,
    container_stage          JSONB NOT NULL DEFAULT '{"state":"not_started"}'::jsonb,

    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_deployments_owner    ON deployments (owner);
CREATE INDEX IF NOT EXISTS idx_deployments_agent_id ON deployments (agent_id);
CREATE INDEX IF NOT EXISTS idx_deployments_phase    ON deployments (phase);

-- Columns added after initial schema. Use IF NOT EXISTS so the file
-- remains idempotent across schema versions.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS sandbox_id TEXT;
-- Framework name from the deploy-time iData binding (role="framework"),
-- validated against /config's supported list. NULL on rows minted before
-- this column existed. Read by clients so nobody has to REMEMBER which
-- harness an agent runs (reset defaults, chat model selector, sealed image).
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS framework TEXT;
-- 0g-harness's old name is dsh. Its rows carry the new name, the one
-- ATTESTOR_FRAMEWORKS lists; the agent's container rewrites the on-chain
-- binding at the agent's first commit (sealed/internal/framework/harness).
-- Matches nothing once every row is renamed.
UPDATE deployments SET framework = '0g-harness' WHERE framework = 'dsh';
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provisioned_at TIMESTAMPTZ;

-- Container record. The first accepted /provision of a container records
-- what its v3 certificate established: the container key, its image hash and
-- the provider instance that signed it (chain, TappRegistry, app id,
-- registration epoch, recovered provider signer). Later boots of the same
-- container send no certificate and are checked against these columns. The
-- seven columns are written in one transaction and cleared together with
-- every new boot ticket, container reset and ownership revocation.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS container_pubkey          BYTEA;
ALTER TABLE deployments DROP COLUMN IF EXISTS container_pubkey_mac;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS container_image_hash      BYTEA;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provider_chain_id         BIGINT;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provider_registry_address BYTEA;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provider_app_id           TEXT;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provider_registered_at    BIGINT;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provider_signer           BYTEA;
-- A key recorded before the certificate columns existed has no certificate
-- behind it; its container must be recreated.
UPDATE deployments SET container_pubkey = NULL
 WHERE container_pubkey IS NOT NULL AND container_image_hash IS NULL;

-- Provision timeout deadline. Written when `sandbox.create` succeeds
-- (handle_deploy / handle_sandbox_recreate). The worker sweep loop
-- flips `container_stage` to Failed once `now > provision_deadline`
-- AND the stage is still Submitted — caters to the case where the
-- container never got far enough to call /provision at all.
-- NULL means "no deadline tracked" (legacy rows or no sandbox yet).
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provision_deadline TIMESTAMPTZ;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS provision_timeout_reason TEXT;
-- The worker's clock for the 30-minute limit on StartStuck sandboxes: set
-- by the first pass of the sweep or the deadline that sees the view,
-- cleared when the view is anything else and on every owner start, stop,
-- reset, transfer and new deploy.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS start_seen_at TIMESTAMPTZ;
-- A deadline is only live while the container stage is Submitted. Releases
-- before 0.4 failed a timed-out or refused boot without clearing it; such a
-- leftover would fail the next boot of that agent while its sandbox is still
-- being created.
UPDATE deployments SET provision_deadline = NULL
 WHERE provision_deadline IS NOT NULL
   AND container_stage->>'state' IS DISTINCT FROM 'submitted';

-- Last /provision validation error visible to operators / dashboard.
-- Written on every /provision rejection (bad pubkey shape, signer
-- mismatch, image_hash not whitelisted, stale attestation, etc.) so
-- "still booting" vs "broken" is distinguishable in the UI without
-- having to grep logs. NULL until first failure.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS last_provision_error    TEXT;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS last_provision_error_at TIMESTAMPTZ;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS last_provision_refusal  TEXT;

-- The last status the current container reported on /status
-- ({"level","reason","at"}). The phase folds a `warning` into running, so
-- this is where a running agent that cannot do its work shows. Cleared with
-- the container record and whenever a boot is authorized or accepted. NULL
-- until the current boot reports.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS container_status JSONB;

-- Partial index for the deadline sweep: only Submitted rows with a
-- deadline are candidates, vastly fewer than the table size in the
-- common case. The cast to text on the JSONB stage probe is what
-- the sweep query uses.
CREATE INDEX IF NOT EXISTS idx_deployments_provision_deadline
    ON deployments (provision_deadline)
    WHERE provision_deadline IS NOT NULL
      AND container_stage->>'state' = 'submitted';

-- Container heartbeat freshness. sealed POSTs /status every 5 min; the
-- /status handler bumps `last_heartbeat`. A worker sweep flips
-- container_stage to Failed when the gap exceeds the staleness
-- threshold (15 min), surfacing sandbox-side terminations (e.g.
-- balance exhaustion) that attestor would otherwise miss.
-- Failed (not Stopped) because the container disappeared on its own
-- and can only be Recreated, never Resumed.
-- NULL on rows that haven't yet received a heartbeat (pre-running).
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS last_heartbeat TIMESTAMPTZ;

-- Partial index for the sweep: only running rows with a heartbeat
-- recorded are candidates. Mirrors the provision-deadline pattern.
CREATE INDEX IF NOT EXISTS idx_deployments_last_heartbeat
    ON deployments (last_heartbeat)
    WHERE last_heartbeat IS NOT NULL
      AND phase = 'running';

-- Agent-declared services moved off the heartbeat onto /hello (signed
-- envelope, fresh per call). Drop the column on the next startup —
-- attestor no longer reads or writes it, and a stale UPDATE from a
-- mid-version rollback would just write into nothing anyway.
ALTER TABLE deployments DROP COLUMN IF EXISTS services;

-- idempotency does NOT FK to deployments — /deploy reserves idempotency
-- before inserting the deployment row, so a FK would fail. The idempotency
-- record is a hint; loss-of-sync with deployments is recoverable.
CREATE TABLE IF NOT EXISTS idempotency (
    key        TEXT PRIMARY KEY,
    seal_id    BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Drop the FK if an earlier schema version created it.
ALTER TABLE idempotency DROP CONSTRAINT IF EXISTS idempotency_seal_id_fkey;

CREATE TABLE IF NOT EXISTS jobs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    payload      JSONB,
    status       TEXT  NOT NULL DEFAULT 'pending',   -- pending | running | done | failed
    picked_by    TEXT,
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    picked_at    TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON jobs (status, created_at);

-- `payload` is plain JSON; the database lives on the tapp FDE volume. Only a
-- pending row holds one: claiming the job, or failing it before it runs,
-- clears it. `kind` and `seal_id` keep a running job identifiable for the
-- reaper; `expires_at` is the owner envelope expiry of a job that only relays
-- that envelope (NULL: the job does not expire); `heartbeat_at` is the
-- worker's liveness stamp while the job runs. `reap_cause` marks a job the
-- reaper failed ('abandoned' | 'expired'); `reap_settled_at` records that its
-- follow-up ran. The reaper retries rows with a cause and no settlement, and
-- the retention sweep keeps them. Payloads written as encrypted envelopes by
-- earlier releases fail as undecodable when claimed (drain the queue before
-- upgrading; see the attestor README).
ALTER TABLE jobs ALTER COLUMN payload DROP NOT NULL;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS kind            TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS seal_id         BYTEA;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS expires_at      TIMESTAMPTZ;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS heartbeat_at    TIMESTAMPTZ;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS reap_cause      TEXT;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS reap_settled_at TIMESTAMPTZ;
-- The claim of a lane walks the pending jobs oldest-first and, for each,
-- asks whether an older job of the same agent is still open; that probe is
-- per-seal, so it reads the open jobs of one agent and not the whole queue.
CREATE INDEX IF NOT EXISTS idx_jobs_open_agents
    ON jobs (seal_id, created_at)
    WHERE status = 'pending' OR status = 'running';

CREATE TABLE IF NOT EXISTS indexer_checkpoints (
    name       TEXT PRIMARY KEY,
    last_block BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Clone retry recipe (issue #147): the static params needed to re-drive a
-- failed clone under the same sealId. NULL on deploy rows.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS clone_params JSONB;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS source_versions BYTEA[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS idx_deployments_source_versions ON deployments (seal_id) WHERE source_versions <> '{}';

-- ── Owner settings document (issue: owner configuration channel) ────────
--
-- ONE document per agent, authored by the owner, stored here as an OPAQUE
-- blob. attestor never parses it, never validates its contents and never
-- logs them: all meaning lives in the sealed container
-- (`sealed/internal/settings`). That is the point — widening the settings
-- vocabulary (a new provider, a new framework knob) must never require an
-- attestor change, so nothing here may grow knowledge of what a field means.
--
-- Deliberately NOT on chain: configuration is re-suppliable (an owner
-- re-picks a model in ten seconds), memory is not. Only the latter earns
-- chain storage.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings JSONB;

-- Last document a container actually BOOTED on: promoted from `settings`
-- when the container reports its post-boot success (`POST /status`
-- status=running while the container track was not already Confirmed).
-- Last-known-good lives server-side, not on the container's disk, because
-- the dangerous case is an owner pushing a document that prevents boot AND
-- the container being recreated — which wipes any local copy. Two framework
-- adapters hard-fail startup without a usable model pin, so that combination
-- would take the agent offline with nothing to fall back to. Also opaque:
-- attestor copies bytes, it does not read them.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_last_good JSONB;

-- Monotonic counter of accepted settings writes. It is also the CAS token:
-- an owner write carries the version it believes is current (`base_version`
-- in the signed message) and lands only if it still matches, so a captured
-- request cannot be replayed to reinstate a superseded document and two
-- clients editing the same agent cannot silently overwrite each other.
-- Counts writes; says nothing about the contents, which attestor does not
-- inspect. 0 = never configured.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_version BIGINT NOT NULL DEFAULT 0;

-- The version `settings_last_good` holds, i.e. the newest document a
-- container has actually BOOTED on. Promotion is keyed on this and nothing
-- else: a `running` report promotes only while
-- `settings_confirmed_version < settings_version`, which makes it idempotent
-- by construction — the 5-minute heartbeat repeats the same report and must
-- not be able to bless a document no boot exercised. (The earlier rule
-- inferred "this is the post-boot report" from the container track not being
-- Confirmed; several paths demote a still-running container out of Confirmed
-- without any boot, so that inference promoted documents nothing had run.)
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_confirmed_version BIGINT NOT NULL DEFAULT 0;

-- How many boots have been served the current unconfirmed document. Bumped
-- by `/provision` while `settings_version > settings_confirmed_version`,
-- reset to 0 whenever a document is written or promoted. Past the first
-- attempt `/provision` serves `settings_last_good` instead: the first boot
-- after a push gets the new document, a container that keeps coming back
-- without ever confirming gets the last one that worked. Keyed on repeated
-- attempts rather than on an error report, because an error report arrives
-- on every failing heartbeat — rolling back there made it impossible to land
-- a configuration change while an agent is unhealthy, which is exactly when
-- an owner most needs to.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_attempts INT NOT NULL DEFAULT 0;
-- The boot (sealed's per-PID-1 boot_id) that made the last counted attempt.
-- A retry of /provision by that same boot is not counted again, so it is
-- served the same document; only a container that comes back as a new boot
-- moves the count past the first attempt.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_attempt_boot BYTEA;
-- Only the first attempt can continue in the sealed binary selected by
-- that settings version. A new generation cannot consume the old handoff.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_attempt_generation BIGINT;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS settings_handover_to BYTEA;


-- Global provider revisions, scoped to the deployment environment. Exact signed
-- bytes and history survive API restarts and are shared by all replicas.
-- Lock parent deployments before its status child, matching lifecycle transactions.
-- Only the latest attested boot may report status. Its opaque status token is
-- encrypted to the container; only the token's SHA-256 is stored here.
CREATE TABLE IF NOT EXISTS container_status_bindings (
    seal_id BYTEA PRIMARY KEY REFERENCES deployments(seal_id) ON DELETE CASCADE,
    binding_hash BYTEA NOT NULL CHECK (octet_length(binding_hash) = 32)
);

-- Lifecycle authorization remains after stop; a resume reuses its ticket.
ALTER TABLE container_status_bindings ALTER COLUMN binding_hash DROP NOT NULL;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS ticket_hash BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS boot_started_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS boot_id BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS authorized_owner BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS authorized_sandbox_id TEXT;
-- Unix seconds when the current ticket was issued. A first provision accepts
-- a certificate issued no earlier than 300 seconds before it. NULL on tickets
-- issued before this column existed: such a container must be recreated.
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS ticket_issued_at BIGINT;
-- The container key the provider certified for the sandbox this attestor
-- created under the current ticket, read from the provider's create response.
-- The first provision must present a certificate for this key: a sealed
-- sandbox created at the provider directly, even one carrying the ticket,
-- has another key. Cleared with every new ticket.
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS authorized_container_pubkey BYTEA;

-- Agent-scoped delegation keeps NFT authority separate from the wallet that
-- owns and pays for its sandbox. Proof bytes are reverified before use.
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS authorized_operator BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS operator_version BIGINT;
CREATE TABLE IF NOT EXISTS operator_grants (
    seal_id BYTEA PRIMARY KEY REFERENCES deployments(seal_id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version > 0),
    owner BYTEA NOT NULL CHECK (octet_length(owner) = 20),
    signed_message_b64 TEXT NOT NULL,
    signature BYTEA NOT NULL,
    transfer_invalidated BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE operator_grants ADD COLUMN IF NOT EXISTS transfer_invalidated BOOLEAN NOT NULL DEFAULT FALSE;
-- Admission cache bound to the original proof bytes, owner and revision.
-- This is not an attestor signature or a substitute for the owner's proof.
ALTER TABLE operator_grants ADD COLUMN IF NOT EXISTS checkpoint_acceptance BYTEA
    CHECK (checkpoint_acceptance IS NULL OR octet_length(checkpoint_acceptance) = 32);


-- Revocation and the exact cleanup targets commit together. No credentials
-- or executable queue payloads live in this outbox.
CREATE TABLE IF NOT EXISTS operator_teardowns (
    seal_id BYTEA NOT NULL REFERENCES deployments(seal_id) ON DELETE CASCADE,
    sandbox_id TEXT NOT NULL CHECK (sandbox_id <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (seal_id, sandbox_id)
);
ALTER TABLE operator_teardowns ADD COLUMN IF NOT EXISTS stop_first BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE operator_teardowns ADD COLUMN IF NOT EXISTS told_at TIMESTAMPTZ;
-- The settings document the current boot was served. A running/warning
-- report confirms the version only when its applied digest equals this one.
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS served_settings_version BIGINT;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS served_settings_digest BYTEA;
-- The boot a stop or a reset has just ended: its container may still hand in
-- one last save (crates/shared/src/commits.rs). over_hash: the boot that said
-- it saves nothing more. ran_hash: the last boot whose agent ran while the
-- attestor saved for it; last_word: what it said at its end about where its
-- data is on chain, for the next container; left_words: why it could not save.
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS closed_hash BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS closed_ticket BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS own_closed_at TIMESTAMPTZ;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS over_hash BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS saving_hash BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS ran_hash BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS ran_ticket BYTEA;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS last_word JSONB;
ALTER TABLE container_status_bindings ADD COLUMN IF NOT EXISTS left_words TEXT;

CREATE TABLE IF NOT EXISTS inference_provider_registry (
    chain_id BIGINT NOT NULL,
    contract BYTEA NOT NULL CHECK (octet_length(contract) = 20),
    version BIGINT NOT NULL CHECK (version > 0),
    document TEXT NOT NULL,
    signature TEXT NOT NULL,
    publisher BYTEA NOT NULL CHECK (octet_length(publisher) = 20),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, contract, version)
);

-- Support development databases that already have the earlier registry table.
-- Old rows without a publisher are never served.
ALTER TABLE inference_provider_registry ADD COLUMN IF NOT EXISTS publisher BYTEA;
-- No acceptance MAC: the table lives on the tapp FDE volume, and every read
-- re-checks the row's environment and version.
ALTER TABLE inference_provider_registry DROP COLUMN IF EXISTS acceptance_mac;

-- ── Credential sets (sealed credential proxy) ────────────────────────────
-- One row per seal: the set the owner signed as posted and the values the
-- container wrote back for that version. The set is deleted when the agent
-- changes hands.
CREATE TABLE IF NOT EXISTS credential_sets (
    seal_id     BYTEA  PRIMARY KEY,
    owner       BYTEA  NOT NULL,
    owner_epoch BIGINT NOT NULL DEFAULT 0,
    version     BIGINT NOT NULL DEFAULT 0,
    document    JSONB  NOT NULL,
    writebacks  JSONB  NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_credential_sets_owner ON credential_sets (owner);
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'credential_sets'
          AND column_name = 'holder'
    ) THEN
        DELETE FROM credential_sets WHERE holder <> owner;
        DELETE FROM credential_sets c
         WHERE c.ctid NOT IN (
             SELECT DISTINCT ON (b.seal_id) b.ctid FROM credential_sets b
              WHERE b.holder = b.owner
              ORDER BY b.seal_id, b.owner_epoch DESC, b.version DESC
         );
        ALTER TABLE credential_sets DROP CONSTRAINT IF EXISTS credential_sets_pkey;
        ALTER TABLE credential_sets ADD PRIMARY KEY (seal_id);
        ALTER TABLE credential_sets DROP COLUMN holder;
    END IF;
END $$;
-- Ownership epoch per seal: the block of the agent's last transfer (0 =
-- never transferred). A set signed for an earlier epoch is refused, so a set
-- the agent's earlier owner signed can never be reinstated.
CREATE TABLE IF NOT EXISTS credential_epochs (
    seal_id    BYTEA  PRIMARY KEY,
    epoch      BIGINT NOT NULL,
    epoch_time BIGINT
);
ALTER TABLE credential_epochs ADD COLUMN IF NOT EXISTS epoch_time BIGINT;
ALTER TABLE credential_epochs ALTER COLUMN epoch_time DROP NOT NULL;
ALTER TABLE credential_epochs ALTER COLUMN epoch_time SET DEFAULT NULL;
UPDATE credential_epochs SET epoch_time = NULL WHERE epoch_time = 0;
-- The container's last reported count of requests waiting for the owner
-- (signed status reports), and the count last notified, so the owner is
-- told when it rises, not on every report.
CREATE TABLE IF NOT EXISTS credential_pending (
    seal_id          BYTEA PRIMARY KEY,
    pending          INT NOT NULL DEFAULT 0,
    notified_pending INT NOT NULL DEFAULT 0,
    notified_at      TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Expiry reminders already sent, one per entry, set version and expiry.
CREATE TABLE IF NOT EXISTS credential_reminders (
    seal_id    BYTEA  NOT NULL,
    name       TEXT   NOT NULL,
    version    BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    sent_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (seal_id, name, version, expires_at)
);
-- Release emails sent (releases.rs): one per owner, release and kind
-- (`published`, `reminder:<until>`).
CREATE TABLE IF NOT EXISTS release_notices (
    owner   BYTEA NOT NULL,
    version TEXT  NOT NULL,
    kind    TEXT  NOT NULL,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (owner, version, kind)
);
-- Where an owner wants to be told about pending requests (owner-signed).
CREATE TABLE IF NOT EXISTS credential_notify (
    owner      BYTEA PRIMARY KEY,
    email      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Recoverable public metadata failures must not hold up ownership revocations.
-- Transfer/security failures never enter the skippable metadata path.
CREATE TABLE IF NOT EXISTS indexer_deadletters (
    chain_id BIGINT NOT NULL,
    contract BYTEA NOT NULL CHECK (octet_length(contract) = 20),
    block_hash BYTEA NOT NULL CHECK (octet_length(block_hash) = 32),
    log_index BIGINT NOT NULL,
    block_number BIGINT NOT NULL,
    raw_log JSONB NOT NULL,
    reason TEXT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 1,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (chain_id, contract, block_hash, log_index)
);

-- Monotonic indexed ownership watermark fences grant admission against an
-- outgoing Transfer observed while the API was still verifying its proof.
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS operator_transfer_block BIGINT NOT NULL DEFAULT 0;

-- Accepted provider responses awaiting authority/binding recovery. No secrets.
CREATE TABLE IF NOT EXISTS runtime_create_results (
    seal_id BYTEA NOT NULL REFERENCES deployments(seal_id) ON DELETE CASCADE,
    generation BIGINT NOT NULL CHECK (generation > 0),
    sandbox_id TEXT NOT NULL CHECK (sandbox_id <> ''),
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (seal_id,generation,sandbox_id)
);

ALTER TABLE runtime_create_results ADD COLUMN IF NOT EXISTS last_attempt TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS delegation_records (
    id bytea NOT NULL,
    owner text NOT NULL,
    holder text NOT NULL,
    kind text NOT NULL,
    agents text[] NOT NULL DEFAULT '{}',
    permissions text[] NOT NULL DEFAULT '{}',
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    signature bytea NOT NULL DEFAULT '\x',
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    revoked_at timestamptz,
    PRIMARY KEY (owner, id)
);
DO $$
DECLARE
    pk_cols text[];
BEGIN
    SELECT array_agg(a.attname ORDER BY a.attname) INTO pk_cols
      FROM pg_index i
      JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
     WHERE i.indrelid = 'delegation_records'::regclass AND i.indisprimary;
    IF pk_cols IS DISTINCT FROM ARRAY['id', 'owner'] THEN
        ALTER TABLE delegation_records DROP CONSTRAINT IF EXISTS delegation_records_pkey;
        ALTER TABLE delegation_records ADD PRIMARY KEY (owner, id);
    END IF;
END $$;
UPDATE delegation_records
   SET holder = '0x0000000000000000000000000000000000000000'
 WHERE holder = '0';
DELETE FROM delegation_records WHERE owner = '0';
CREATE INDEX IF NOT EXISTS delegation_records_owner ON delegation_records (owner);
CREATE INDEX IF NOT EXISTS delegation_records_holder ON delegation_records (holder);

CREATE TABLE IF NOT EXISTS delegation_envelope_nonces (
    nonce text PRIMARY KEY,
    seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS delegation_session_cutoffs (
    owner text PRIMARY KEY,
    cutoff bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS delegation_operator_cutoffs (
    owner text PRIMARY KEY,
    cutoff bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS delegation_revoke_sessions_watermarks (
    owner text NOT NULL,
    kind text NOT NULL DEFAULT 'session',
    request_ts bigint NOT NULL,
    PRIMARY KEY (owner, kind)
);
ALTER TABLE delegation_revoke_sessions_watermarks
    ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'session';
ALTER TABLE delegation_revoke_sessions_watermarks
    DROP CONSTRAINT IF EXISTS delegation_revoke_sessions_watermarks_pkey;
DO $$
BEGIN
    ALTER TABLE delegation_revoke_sessions_watermarks
        ADD PRIMARY KEY (owner, kind);
EXCEPTION
    WHEN duplicate_table THEN NULL;
END
$$;

CREATE TABLE IF NOT EXISTS sandbox_placements (
    sandbox_id text primary key,
    broker_app_id text not null,
    seal_id bytea not null,
    payer text not null,
    provider_app_id text not null,
    preview_urls jsonb not null,
    hourly_micros bigint,
    stopped_hourly_micros bigint,
    created_at timestamptz not null default now()
);
ALTER TABLE sandbox_placements ADD COLUMN IF NOT EXISTS hourly_micros bigint;
ALTER TABLE sandbox_placements ADD COLUMN IF NOT EXISTS stopped_hourly_micros bigint;

CREATE TABLE IF NOT EXISTS spent_envelopes (
    wallet text,
    nonce text,
    expires_at bigint,
    primary key (wallet, nonce)
);
CREATE INDEX IF NOT EXISTS spent_envelopes_expires_at ON spent_envelopes (expires_at);

CREATE TABLE IF NOT EXISTS placed_creates (
    id bigserial primary key,
    broker_app_id text not null,
    seal_id bytea not null,
    payer text not null,
    sent_at timestamptz not null default now()
);
CREATE INDEX IF NOT EXISTS placed_creates_payer ON placed_creates (payer);
CREATE INDEX IF NOT EXISTS placed_creates_sent_at ON placed_creates (sent_at);

CREATE TABLE IF NOT EXISTS agent_commits (
    seal_id      BYTEA NOT NULL REFERENCES deployments(seal_id) ON DELETE CASCADE,
    number       BIGINT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('queued', 'sending', 'done', 'stale', 'failed')),
    boot         BYTEA NOT NULL,
    last         BOOLEAN NOT NULL,
    payload_hash BYTEA NOT NULL,
    payload      TEXT,
    version      BYTEA NOT NULL,
    bases        BYTEA[] NOT NULL,
    owner        BYTEA NOT NULL,
    ticket       BYTEA,
    tx_hash      BYTEA,
    gas          BIGINT,
    block        BIGINT,
    reason       TEXT,
    worker       TEXT,
    tries        INT NOT NULL DEFAULT 0,
    saves        INT NOT NULL DEFAULT 0,
    paid_until   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL,
    tried_at     TIMESTAMPTZ,
    again_at     TIMESTAMPTZ,
    kept_at      TIMESTAMPTZ,
    sent_at      TIMESTAMPTZ,
    settled_at   TIMESTAMPTZ,
    PRIMARY KEY (seal_id, number)
);
ALTER TABLE agent_commits ADD COLUMN IF NOT EXISTS reverts INT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS agent_commits_open ON agent_commits (seal_id, number) WHERE state IN ('queued', 'sending');
CREATE INDEX IF NOT EXISTS agent_commits_version ON agent_commits (seal_id, version);
CREATE INDEX IF NOT EXISTS agent_commits_undone ON agent_commits (settled_at) WHERE state IN ('stale', 'failed');
CREATE INDEX IF NOT EXISTS agent_commits_paid ON agent_commits (settled_at) INCLUDE (saves) WHERE saves > 0;

CREATE TABLE IF NOT EXISTS agent_files (
    seal_id BYTEA NOT NULL REFERENCES deployments(seal_id) ON DELETE CASCADE,
    account TEXT NOT NULL,
    hash    BYTEA NOT NULL,
    size    BIGINT NOT NULL,
    since   BIGINT NOT NULL,
    until   BIGINT,
    PRIMARY KEY (seal_id, account, hash, since)
);
CREATE UNIQUE INDEX IF NOT EXISTS agent_files_named ON agent_files (seal_id, account, hash) WHERE until IS NULL;
ALTER TABLE agent_files ADD COLUMN IF NOT EXISTS going TIMESTAMPTZ;
ALTER TABLE agent_files ADD COLUMN IF NOT EXISTS gone TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS agent_files_there ON agent_files (account, hash) INCLUDE (size) WHERE gone IS NULL;
CREATE INDEX IF NOT EXISTS agent_files_former ON agent_files (seal_id) WHERE until IS NOT NULL AND gone IS NULL;

CREATE TABLE IF NOT EXISTS wallet_transactions (
    sender     BYTEA NOT NULL,
    nonce      BIGINT NOT NULL,
    what       TEXT NOT NULL,
    raw        BYTEA NOT NULL,
    hashes     BYTEA[] NOT NULL,
    void       BOOLEAN NOT NULL,
    tip        NUMERIC NOT NULL,
    most       NUMERIC NOT NULL,
    priced_at  TIMESTAMPTZ NOT NULL,
    settled_at TIMESTAMPTZ,
    PRIMARY KEY (sender, nonce)
);
ALTER TABLE wallet_transactions ADD COLUMN IF NOT EXISTS settled_block BIGINT;
CREATE INDEX IF NOT EXISTS wallet_transactions_hashes ON wallet_transactions USING GIN (hashes);
CREATE INDEX IF NOT EXISTS wallet_transactions_settled ON wallet_transactions (sender, settled_at);
CREATE TABLE IF NOT EXISTS storage_accounts (
    seal_id bytea primary key,
    account_id text unique,
    key_number integer not null default 0, key_id text, key_address text, key_principal text, key_owner text,
    card_id text, card_owner text, cap_micros bigint,
    wanted_card text, wanted_owner text,
    state text not null default 'none', ends_at bigint, read_ms bigint not null default 0,
    tried_at bigint not null default 0,
    turn text, turn_until timestamptz,
    created_at timestamptz not null default now()
);
ALTER TABLE storage_accounts ADD COLUMN IF NOT EXISTS cleaner_number integer not null default 0;
ALTER TABLE storage_accounts ADD COLUMN IF NOT EXISTS cleaner_address text;
CREATE TABLE IF NOT EXISTS storage_guests (
    account_id text not null, seal_id bytea not null, owner text not null,
    key_number integer not null, key_id text not null, key_address text not null, key_principal text not null,
    expires_at bigint not null, month_micros bigint not null,
    primary key (account_id, seal_id)
);

CREATE TABLE IF NOT EXISTS first_data (
    root       BYTEA PRIMARY KEY,
    seal_id    BYTEA NOT NULL REFERENCES deployments(seal_id) ON DELETE CASCADE,
    content    BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    next_try   TIMESTAMPTZ NOT NULL DEFAULT now(),
    tries      INT NOT NULL DEFAULT 0,
    last_error TEXT,
    sent_at    TIMESTAMPTZ,
    tx_hash    BYTEA,
    stored_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS first_data_of ON first_data (seal_id);
CREATE INDEX IF NOT EXISTS first_data_due ON first_data (next_try) WHERE stored_at IS NULL;
CREATE INDEX IF NOT EXISTS first_data_stored ON first_data (stored_at) WHERE stored_at IS NOT NULL;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS credentials_awaited_until TIMESTAMPTZ;
ALTER TABLE deployments ADD COLUMN IF NOT EXISTS storage_card_awaited_until TIMESTAMPTZ;

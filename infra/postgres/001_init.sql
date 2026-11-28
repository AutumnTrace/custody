-- Two schemas, two roles, no overlap in what they may do:
--   vault    subject pseudonyms and wrapped data keys
--            ingest may create subjects, never delete them;
--            the console may read and delete (erase) them, never create.
--   console  the console's read model and outbox. Ingest has no access.
-- The roles are created by tools/migrate.ts, which also sets their passwords.

create schema if not exists vault;
create schema if not exists console;
revoke all on schema vault from public;
revoke all on schema console from public;

create table if not exists vault.subjects (
  tenant       text        not null,
  subject      uuid        not null,
  email_hmac   bytea       not null,
  wrapped_dek  bytea       not null,
  created_at   timestamptz not null default now(),
  primary key (tenant, subject),
  unique (tenant, email_hmac)
);

-- Read model, rebuilt from Kafka by the projector. Sealed fields stay sealed.
create table if not exists console.events (
  id           uuid        primary key,
  tenant       text        not null,
  subject      uuid        not null,
  type         text        not null,
  producer     text        not null,
  kid          text        not null,
  ts           timestamptz not null,
  appended_at  timestamptz not null,
  topic        text        not null,
  partition    int         not null,
  "offset"     bigint      not null,
  data         jsonb       not null,
  sealed       jsonb
);
create index if not exists events_tenant_time on console.events (tenant, appended_at desc);
create index if not exists events_tenant_subject on console.events (tenant, subject, appended_at desc);

create table if not exists console.detections (
  detection_id uuid        primary key,  -- deterministic: re-emitted detections collapse here
  event_id     uuid        not null,
  tenant       text        not null,
  subject      uuid        not null,
  rule         text        not null,
  severity     text        not null,
  data         jsonb       not null,
  appended_at  timestamptz not null
);
create index if not exists detections_tenant_time on console.detections (tenant, appended_at desc);

create table if not exists console.quarantine (
  topic        text        not null,
  partition    int         not null,
  "offset"     bigint      not null,
  reason       text        not null,
  detail       text        not null,
  claimed      jsonb       not null,
  sha256       text        not null,
  size         int         not null,
  seen_by      text[]      not null,
  appended_at  timestamptz not null,
  first_seen   timestamptz not null default now(),
  primary key (topic, partition, "offset")
);
create index if not exists quarantine_time on console.quarantine (first_seen desc);

create table if not exists console.erasures (
  tenant       text        not null,
  subject      uuid        not null,
  requested_by text        not null,
  ticket       text,
  erased_at    timestamptz not null,
  primary key (tenant, subject)
);

create table if not exists console.audit (
  audit_id     uuid        primary key,
  tenant       text        not null,
  subject      uuid        not null,
  revealed     uuid        not null,
  actor        text        not null,
  role         text        not null,
  reason       text        not null,
  at           timestamptz not null
);
create index if not exists audit_tenant_time on console.audit (tenant, at desc);

-- Events waiting to be produced, written in the same transaction as the
-- change they announce (an erasure, a reveal), so neither can happen without
-- its event. Rows hold drafts, not envelopes: the relay signs at publish time,
-- so an outage longer than the freshness window can't make them stale.
create table if not exists console.outbox (
  id           bigserial   primary key,
  type         text        not null,
  tenant       text        not null,
  subject      uuid        not null,
  data         jsonb       not null,
  created_at   timestamptz not null default now()
);

grant usage on schema vault to custody_ingest, custody_console;
grant select, insert on vault.subjects to custody_ingest;
grant select, delete on vault.subjects to custody_console;

grant usage on schema console to custody_console;
grant select, insert, update, delete on all tables in schema console to custody_console;
grant usage, select on all sequences in schema console to custody_console;

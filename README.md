# custody

[![CI](https://github.com/AutumnTrace/custody/actions/workflows/ci.yml/badge.svg)](https://github.com/AutumnTrace/custody/actions/workflows/ci.yml)

A multi-tenant sign-in telemetry pipeline on Kafka, NestJS and React, built so that no service acts on a record it can't verify. Every event is signed by the service that produced it. Email, IP and user agent travel sealed under a key that belongs to one person, and erasing that person means deleting the key. Brute force and impossible travel are detected by a consumer group that scales by partition. Anything that fails verification goes to quarantine with a reason, instead of being processed.

![The console overview under 3,000 sign-ins per second: tiles for sign-ins, failures, people, detections and quarantined records; a throughput chart where records appended to signin.events and records processed by the detector group track each other at about 3,000 per second; the 12 partitions coloured by which of three detector instances owns them, four each, with per-partition lag; and a list of brute-force and impossible-travel detections.](docs/media/overview.png)

## Run it

With Docker:

```sh
pnpm install
pnpm secrets                         # dev CA, broker keystore, SCRAM users, signing keys, demo logins
docker compose up --build --wait     # broker, Postgres, ingest, 2 detectors, console
open http://localhost:4300           # logins are printed by `pnpm secrets`, also in .secrets/demo/logins.json
pnpm load --duration 30 --rate 2000  # realistic traffic, with a 1% share of attacks
pnpm attack                          # 13 hostile scenarios, each with its expected outcome
```

Without Docker (how it was built, on Windows): a Kafka 4.4 distribution, Java 17+ and Postgres 18.

```sh
pnpm install && pnpm secrets
KAFKA_HOME=~/kafka_2.13-4.4.0 pnpm kafka    # TLS + SCRAM + ACL broker in the foreground
pnpm provision                              # topics, topic configs, ACLs
PGPORT=5432 pnpm migrate                    # database, two roles, schemas
pnpm build && PGPORT=5432 pnpm dev --detectors 3
```

Tests: `pnpm test` (111 unit), then with the stack running `pnpm test:it` (11 integration), `pnpm test:e2e` (13 Playwright) and `pnpm attack`.

## A minute with it

1. Sign in as the investigator. Overview shows the 12 partitions of `signin.events`, coloured by the detector instance that owns each one. Start more detectors and the group rebalances; the colours follow.
2. Run `pnpm load`. The two throughput lines (appended, processed by the detector group) move together, and detections start arriving.
3. Open Events. Nothing personal is on screen: the browser never receives an email or IP unless you press Reveal, give a reason, and the audit event is committed first.
4. Run `pnpm attack`. Quarantine fills with tampered, forged, replayed, stale, mis-routed and malformed records, each with the check that stopped it and which consumers saw it.
5. Sign in as the privacy officer and erase a subject. Their events stay in Kafka and still verify, but Reveal now answers 410 for everyone.

![The Events table with every personal field marked sealed, and the reveal dialog open on one event: email, IP and user agent shown, with the id of the audit entry that was written first.](docs/media/events-reveal.png)

## How it fits together

```mermaid
flowchart LR
  tenants([tenant systems]) -- "HTTPS, API key" --> ingest[ingest<br/>pseudonymise, seal, sign]
  ingest -- "signin.events" --> kafka[(Kafka<br/>TLS, SCRAM, ACLs)]
  kafka -- "signin.events<br/>12 partitions" --> detector[detector × N<br/>one consumer group]
  detector -- "detections, quarantine" --> kafka
  kafka -- "every topic" --> console[console<br/>projector, API, SSE]
  console -- "control.erasures, audit.access<br/>via transactional outbox" --> kafka
  kafka -- "control.erasures" --> ingest
  ingest -- "vault schema" --> pg[(Postgres)]
  console -- "vault + console schemas" --> pg
  browser([React console]) -- "same origin, SSE" --> console
```

- **ingest** (`apps/ingest`) authenticates the tenant by API key (stored as SHA-256 and compared in constant time), turns the email into a random per-tenant pseudonym from the vault, replaces the IP with a keyed hash for grouping, seals email, IP and user agent with AES-256-GCM under that person's data key, signs the envelope with Ed25519 and produces it keyed by `tenant:subject`. It has a per-tenant token bucket and answers 503 with `Retry-After` when the producer can't deliver.
- **detector** (`apps/detector`) is one consumer group across instances. Because the record key is `tenant:subject`, one instance sees all of a person's sign-ins, in order, so brute force (5 failures in 5 minutes) and impossible travel (> 500 km at > 900 km/h) need no coordination. Detections are signed envelopes with a deterministic `detectionId`.
- **console** (`apps/console`) verifies and projects every topic into Postgres, one transaction per batch, and serves the React app, a REST API and a live SSE feed driven by Postgres `LISTEN`, so the feed only shows rows that have committed. Reveals and erasures go through a transactional outbox.
- **packages/envelope** is the format: canonical JSON (RFC 8785 for the values used), signing, sealing and `verifyRecord`. **packages/platform** wires a service into Nest: the Kafka client, signing producer, verifying consumer, trust registry, vault, metrics and health.

The Kafka client is Confluent's `@confluentinc/kafka-javascript` (librdkafka underneath). KafkaJS hasn't been maintained since 2023, and Nest's built-in Kafka transport is built on it, so the platform package has its own small consumer and producer layer instead of `@nestjs/microservices`.

### The decision everything else hangs on: trust the broker's clock

A verifier has to reject replayed and stale events, but it can't use its own clock: a consumer catching up on an hour of lag, or rebuilding from offset 0, would then reject everything. A producer's timestamp can't be trusted either, since it signs whatever it likes.

So every enveloped topic uses `message.timestamp.type=LogAppendTime`. The broker overwrites the record timestamp when it appends, and the producer can't set it. Freshness compares two times that were both fixed when the record was written: the signed `ts`, and the broker's append time.

```mermaid
sequenceDiagram
  participant I as ingest
  participant B as broker
  participant C as consumer (now or hours later)
  I->>I: sign envelope, ts = T
  I->>B: produce
  B->>B: append, record time = A (broker clock)
  C->>B: fetch
  C->>C: A - T ≤ 120 s, T - A ≤ 5 s → fresh
  C->>C: key valid at A? event id seen at other coordinates?
  Note over C: the answer is the same live, after lag, or on a rebuild
```

The same append time decides key validity, so revoking a signing key rejects records appended after the revocation while older ones keep verifying on a rebuild. A few timing rules follow from this, and every service checks them at start-up (`packages/platform/src/settings.ts`):

| Setting | Value | Why |
| --- | --- | --- |
| producer `message.timeout.ms` | 30 s | an honest record reaches the broker within this, or the send fails |
| max age (append − ts) | 120 s | must exceed the delivery timeout plus clock drift, or a slow broker gets honest events quarantined |
| max future (ts − append) | 5 s | producer clock drift |
| dedupe window | 150 s | must cover max age + max future: every replay is either remembered or already stale |

Replays are told apart from redeliveries by where the id was seen. The same event id at the same topic, partition and offset is a redelivery after a restart or rebalance: skip it and commit. The same id in a different record is a replay. The record key must equal the envelope's `tenant:subject`, so a replay always lands on the original's partition, and a per-partition window is enough.

### What a consumer checks, in order

`verifyRecord` (`packages/envelope/src/verify.ts`) runs these checks in a fixed order. Nothing is parsed deeply until the signature says who wrote it, and an id is only remembered once a record passes everything.

1. size (64 KiB) and outer shape → `malformed`
2. key id in the trust registry → `unknown-key`; Ed25519 signature over a domain-separated canonical form → `bad-signature`
3. the key's producer → `producer-mismatch`; validity at append time → `key-not-yet-valid`, `revoked-key`; event types it may sign → `type-not-allowed`
4. the topic may carry this type → `wrong-topic`; record key is `tenant:subject` → `key-mismatch`
5. payload schemas, and the sealed block present exactly when it must be → `schema`
6. append time against signed time → `stale`, `future`
7. id already seen in another record → `replay`

![The Quarantine view after pnpm attack: filter chips per rejection reason with counts, and rows with the reason, the verifier's detail, the record's topic, partition and offset, the producer and key id the record claimed, which consumers rejected it, its size and SHA-256.](docs/media/quarantine.png)

### Personal data and erasure

Each person gets a random pseudonym and a 256-bit data key per tenant, stored in `vault.subjects` with the key wrapped under a key-encryption key (AES-GCM, bound to tenant and subject). The pseudonym is random rather than derived from the email, so once the row is gone nothing links it back to the person.

Erasure deletes that row in the same Postgres transaction as the outbox entry announcing it (`apps/console/src/api.ts`). The events stay in Kafka, immutable and still verifiable, but their sealed fields can't be opened by anyone. Ingest instances drop their cached key when the signed `subject.erased` event arrives; in the integration test a new sign-in from the same email gets a fresh pseudonym about 0.8 s after the erase call.

A reveal opens one event's sealed fields for an investigator, with a reason. The `pii.revealed` audit event is committed to the outbox before the plaintext is returned: no audit, no reveal.

Outbox rows are drafts, not signed envelopes. The relay signs at publish time, so an outbox outage longer than the freshness window can't make an erasure stale. If the relay crashes after Kafka acknowledged a row but before deleting it, the row goes out again under a new envelope id; consumers accept both copies and the business key (tenant and subject, or `auditId`) collapses them.

### Least privilege

The broker runs TLS 1.3 with SCRAM-SHA-512, and `allow.everyone.if.no.acl.found=false`. Each service has its own principal (`packages/platform/src/topology.ts`):

| Principal | May | May not |
| --- | --- | --- |
| `svc-ingest` | write `signin.events`; read `control.erasures` in `ingest.*` groups | read sign-ins back, write detections, touch audit or quarantine |
| `svc-detector` | read `signin.events` in group `detector`; write `detections`, `quarantine` | write sign-ins, read anything else |
| `svc-console` | read every topic in `console.*` groups; write `control.erasures`, `audit.access`, `quarantine`; describe group `detector` | write sign-ins or detections |

Postgres has the same split: `custody_ingest` may create subjects but never delete one and has no access to the console schema; `custody_console` may read and delete (erase) subjects but never create one. In Compose, each container mounts only its own secrets directory, read-only.

## What happens when things go wrong

| Situation | What the system does | Where it's shown |
| --- | --- | --- |
| A field is changed after signing | `bad-signature`, quarantined by detector and console | `pnpm attack tamper`; `verify.test.ts` |
| Someone signs with their own key under ingest's key id | `bad-signature` | `attack forged-kid` |
| A stolen ingest key signs a detection | `type-not-allowed`; the broker also refuses ingest writing to `detections` | `attack wrong-type`, `attack acl-write` |
| A valid event is written again | `replay` (different coordinates, same id) | `attack replay`; `verify.test.ts` |
| An old signed event is re-sent later | `stale`, judged on broker time | `attack stale`; integration "stamps records with its own clock" |
| A record is routed to another subject's partition | `key-mismatch` | `attack key-mismatch` |
| The ingest password is used to read sign-ins | the broker refuses: topic authorization failed | `attack acl-read` |
| A client without TLS, with a wrong password, or trusting another CA | refused at connect | `tests/pipeline.it.test.ts` "the broker" |
| A tenant's API key posts a sign-in for another tenant | 400: the request schema has no tenant field; the tenant comes from the key | `attack cross-tenant` |
| A user opens another tenant's event | 404, the same as a missing id | `pipeline.it.test.ts` "tenants"; e2e |
| The detector crashes after producing detections | redelivery; same `detectionId`, one row | `rules.test.ts`; `projector.ts` |
| The console restarts and loses its in-memory window | the Postgres primary key catches the replay | `projector.ts` `insertSignIns` |
| Kafka can't take a write within 30 s | ingest answers 503 with `Retry-After`; nothing arrives late | `signins.ts`, `settings.ts` |
| A broken `trust.json` edit | the last good registry stays in force | `platform.test.ts` "TrustStore" |

## Measured

All on one machine (AMD Ryzen 7 9800X3D, 32 GB, Windows 11), with everything on it at once: the broker, Postgres, five service processes and the load generator. These are not cluster numbers.

- Steady 3,000 sign-ins/s for 75 s through ingest (100-event batches): request p50 41 ms, p99 51 ms, every request 202.
- Unthrottled (250-event batches, 8 concurrent, three detectors): 6,861 and 7,379 sign-ins/s accepted in two runs of 60,000, every request 202, request p50 under 290 ms.
- Broker append to processed by the detector, across the steady run and an unthrottled one with three detectors: 96–97% of records within 50 ms on each instance, all within 250 ms.
- With one detector, an unthrottled run at 7,321/s left the detector and projector lag at 0 on every partition three seconds after it ended.
- Erasure reaches ingest's key cache in about 0.8 s (integration test, including its own polling).
- On a standard GitHub runner, with the broker, Postgres and every service on it: 30,000 sign-ins at 2,666/s (250-event batches). CI publishes this run in each job summary.

## Files worth reviewing

1. `packages/envelope/src/verify.ts`: the verifier, its check order, and the replay window.
2. `packages/platform/src/kafka.ts`: the verifying consumer-group worker, quarantine reports, and commit-after-handle.
3. `apps/console/src/api.ts` with `outbox.ts`: reveal with audit-first, and erasure by key deletion.

## Limits, trade-offs, next

- Detector state is in memory, per owned partition, and goes with the partition on a rebalance. A brute-force window that straddles a rebalance can be missed. Next: rebuild a newly assigned partition's last five minutes from Kafka (`offsetsForTimes`) with alerts suppressed while it catches up.
- Between an erasure and ingest receiving `subject.erased`, a new sign-in from that person is sealed under the erased key: unreadable, not leaked, but lost. The cache TTL (60 s) bounds this if the event never arrives.
- Ingest has no request idempotency key, so a client retrying after a timeout can record a sign-in twice (with two envelope ids, which is correct but not what the client meant). Next: an `Idempotency-Key` header.
- Single broker with replication factor 1. Production needs three brokers, RF 3 and `min.insync.replicas=2`; nothing in the services assumes one broker.
- The key-encryption key is a file. In production it would be a KMS, behind the same `KeyWrapper` interface.
- `trust.json` reloads without a restart, but there is no key-rotation command yet.
- Quarantined records can be inspected but not re-driven.

## Repository layout

```
packages/envelope   format, signing, sealing, verifyRecord (no framework)
packages/platform   Nest module: Kafka, trust, vault, metrics, health, topology
apps/ingest         HTTP ingest
apps/detector       detection consumer group
apps/console        projector, API, SSE, outbox; serves apps/web
apps/web            React console (Vite), Playwright tests
tools               secrets, native broker, provisioning, migrations, dev runner, load, attacks
infra               broker config template, compose entrypoint, SQL
tests               integration tests against a running stack
```

## Notes from building it

- `max.message.bytes` limits a whole compressed producer batch, not a record. Capping it at 64 KiB on the sign-in topic looked like input validation and made the broker refuse busy batches (8 of 240 requests answered 503 in an unthrottled run). The per-record limit belongs in the verifier; `pnpm provision` now reconciles topic configs on existing clusters.
- A CA test that corrupted the last bytes of our own CA still connected: a trust anchor's signature isn't checked, only its key and name. The test now builds a second, unrelated CA.
- Outbox rows started as signed envelopes. That fails exactly when it matters: after an outage longer than the freshness window, every queued erasure would arrive stale. They are drafts now, signed when published.
- On Linux CI the console sometimes died with SIGSEGV during start-up, never on Windows. Start-up logs showed it always happened right after the pipeline sampler connected and fired four admin requests in parallel at a fresh cluster whose group coordinator was still loading. The sampler now starts only after the console's own consumer has joined its group, and makes one request at a time; Kafka clients in a process also connect one after another (`connectInTurn`). I couldn't get a native backtrace (the crash didn't reproduce under gdb), so this is a removed trigger, not a root cause.
- Kafka 4's Windows `.bat` launchers overflow cmd's 8 KB line limit with about 110 jars on the classpath; `tools/kafka-native.ts` starts Java directly with a wildcard classpath, which also makes it the same on every OS.

## License

MIT

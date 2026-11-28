# Changelog

## 0.1.0

First release.

- Envelope format: canonical JSON, Ed25519 signatures with domain separation, AES-256-GCM sealed fields bound to their event, and `verifyRecord` with thirteen named rejection reasons judged against the broker's append time.
- Secured single-node Kafka 4.4 (KRaft, TLS 1.3, SCRAM-SHA-512, deny-by-default ACLs), runnable without Docker; provisioning that creates topics, reconciles topic configs and applies least-privilege ACLs.
- ingest: tenant API keys, per-tenant rate limit, vault pseudonyms, keyed IP tokens, sealed personal fields.
- detector: brute-force and impossible-travel rules in one consumer group, state per owned partition, deterministic detection ids.
- console: idempotent projection into Postgres, live feed after commit, role permissions, audited reveal, crypto-shredding erasure through a transactional outbox, pipeline view of partition ownership and lag.
- React console with live events, reveal, erasure, quarantine and audit views.
- Docker Compose stack; CI runs unit, integration, attack, Playwright and Compose checks.

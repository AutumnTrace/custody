import {
  BadRequestException,
  Body,
  Controller,
  Get,
  GoneException,
  HttpCode,
  Inject,
  NotFoundException,
  Param,
  Post,
  Query,
  Sse,
  UseGuards,
  type MessageEvent,
} from '@nestjs/common';
import { open, sealingAad, uuidv7, type Sealed, type SignInPii } from '@custody/envelope';
import { PG_POOL, SubjectVault } from '@custody/platform';
import type pg from 'pg';
import { bufferTime, filter, interval, map, merge, Observable } from 'rxjs';
import { z } from 'zod';
import { AuthGuard, can, CurrentUser, Requires, type User } from './auth.ts';
import { LiveFeed, PipelineSampler } from './live.ts';
import { enqueue } from './outbox.ts';
import type { LiveItem } from './projector.ts';

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const ListQuery = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  before: z.iso.datetime().optional(),
  subject: uuid.optional(),
  reason: z.string().max(32).optional(),
});

function parse<S extends z.ZodType>(schema: S, value: unknown): z.infer<S> {
  const r = schema.safeParse(value);
  if (!r.success) {
    const issue = r.error.issues[0];
    throw new BadRequestException(`${issue?.path.join('.') || 'input'}: ${issue?.message}`);
  }
  return r.data;
}

@Controller('api')
@UseGuards(AuthGuard)
export class ApiController {
  constructor(
    @Inject(PG_POOL) private readonly pool: pg.Pool,
    private readonly vault: SubjectVault,
    private readonly live: LiveFeed,
    private readonly pipeline: PipelineSampler,
  ) {}

  @Get('events')
  @Requires('events:read')
  async events(@CurrentUser() user: User, @Query() query: unknown) {
    const q = parse(ListQuery, query);
    const { rows } = await this.pool.query(
      `select e.id, e.subject, e.type, e.producer, e.kid, e.ts, e.appended_at, e.partition, e."offset", e.data,
              e.sealed is not null as sealed, x.subject is not null as erased
         from console.events e
         left join console.erasures x on x.tenant = e.tenant and x.subject = e.subject
        where e.tenant = $1 and ($2::timestamptz is null or e.appended_at < $2) and ($3::uuid is null or e.subject = $3)
        order by e.appended_at desc, e.id desc
        limit $4`,
      [user.tenant, q.before ?? null, q.subject ?? null, q.limit],
    );
    return { items: rows.map(eventRow) };
  }

  /**
   * Opens a sign-in's sealed fields. The audit event is committed to the
   * outbox before the plaintext leaves this method: no audit, no reveal.
   */
  @Post('events/:id/reveal')
  @Requires('pii:reveal')
  @HttpCode(200)
  async reveal(@CurrentUser() user: User, @Param('id') id: string, @Body() body: unknown) {
    parse(uuid, id);
    const { reason } = parse(z.strictObject({ reason: z.string().trim().min(8, 'say why, in at least 8 characters').max(200) }), body);
    const { rows } = await this.pool.query<{ subject: string; type: string; sealed: Sealed | null }>(
      'select subject, type, sealed from console.events where id = $1 and tenant = $2',
      [id, user.tenant],
    );
    const row = rows[0];
    // Another tenant's event id gets the same answer as one that doesn't exist.
    if (!row) throw new NotFoundException('no such event');
    if (!row.sealed) throw new BadRequestException('this event has no sealed fields');
    const dek = await this.vault.dekFor(user.tenant, row.subject);
    if (!dek) throw new GoneException({ statusCode: 410, message: 'the subject was erased; the sealed fields can no longer be opened', erased: true });
    const pii = open(row.sealed, dek, sealingAad({ id, type: row.type, tenant: user.tenant, subject: row.subject })) as SignInPii;

    const auditId = uuidv7();
    const client = await this.pool.connect();
    try {
      await client.query('begin');
      await enqueue(client, {
        type: 'pii.revealed',
        tenant: user.tenant,
        subject: row.subject,
        data: { auditId, eventId: id, actor: user.email, role: user.role, reason },
      });
      await client.query('commit');
    } catch (err) {
      await client.query('rollback').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
    return { id, auditId, pii };
  }

  /**
   * Crypto-shredding: deletes the subject's data key and pseudonym in the
   * vault, and queues the signed `subject.erased` event, in one transaction.
   * The events stay in Kafka; their sealed fields can't be opened any more.
   */
  @Post('subjects/:subject/erase')
  @Requires('subjects:erase')
  @HttpCode(202)
  async erase(@CurrentUser() user: User, @Param('subject') subject: string, @Body() body: unknown) {
    parse(uuid, subject);
    const { ticket } = parse(z.strictObject({ ticket: z.string().trim().max(64).nullable().default(null) }), body ?? {});
    const client = await this.pool.connect();
    try {
      await client.query('begin');
      const erased = await this.vault.erase(client, user.tenant, subject);
      if (!erased) {
        await client.query('rollback');
        throw new NotFoundException('no such subject, or it was already erased');
      }
      await client.query(
        `insert into console.erasures (tenant, subject, requested_by, ticket, erased_at) values ($1, $2, $3, $4, now())
         on conflict (tenant, subject) do nothing`,
        [user.tenant, subject, user.email, ticket],
      );
      await enqueue(client, { type: 'subject.erased', tenant: user.tenant, subject, data: { requestedBy: user.email, ticket } });
      await client.query('commit');
    } catch (err) {
      await client.query('rollback').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
    return { subject, erased: true };
  }

  @Get('detections')
  @Requires('detections:read')
  async detections(@CurrentUser() user: User, @Query() query: unknown) {
    const q = parse(ListQuery, query);
    const { rows } = await this.pool.query(
      `select detection_id, event_id, subject, rule, severity, data, appended_at from console.detections
        where tenant = $1 and ($2::timestamptz is null or appended_at < $2) and ($3::uuid is null or subject = $3)
        order by appended_at desc limit $4`,
      [user.tenant, q.before ?? null, q.subject ?? null, q.limit],
    );
    return {
      items: rows.map((r) => ({
        detectionId: r.detection_id,
        eventId: r.event_id,
        subject: r.subject,
        rule: r.rule,
        severity: r.severity,
        summary: r.data.summary,
        evidence: r.data.evidence,
        metrics: r.data.metrics,
        windowStart: r.data.windowStart,
        windowEnd: r.data.windowEnd,
        appendedAt: r.appended_at,
      })),
    };
  }

  /**
   * Rejected records whose (unauthenticated) header claims this tenant, or
   * claims no tenant at all. Raw bytes are never served, only their hash.
   */
  @Get('quarantine')
  @Requires('quarantine:read')
  async quarantine(@CurrentUser() user: User, @Query() query: unknown) {
    const q = parse(ListQuery, query);
    const { rows } = await this.pool.query(
      `select topic, partition, "offset", reason, detail, claimed, sha256, size, seen_by, appended_at, first_seen from console.quarantine
        where (claimed->>'tenant' = $1 or claimed->>'tenant' is null) and ($2::text is null or reason = $2)
          and ($3::timestamptz is null or first_seen < $3)
        order by first_seen desc limit $4`,
      [user.tenant, q.reason ?? null, q.before ?? null, q.limit],
    );
    return {
      items: rows.map((r) => ({
        topic: r.topic,
        partition: r.partition,
        offset: String(r.offset),
        reason: r.reason,
        detail: r.detail,
        claimed: r.claimed,
        sha256: r.sha256,
        size: r.size,
        seenBy: r.seen_by,
        appendedAt: r.appended_at,
        firstSeen: r.first_seen,
      })),
    };
  }

  @Get('audit')
  @Requires('audit:read')
  async audit(@CurrentUser() user: User, @Query() query: unknown) {
    const q = parse(ListQuery, query);
    const [audit, erasures] = await Promise.all([
      this.pool.query(
        `select audit_id, subject, revealed, actor, role, reason, at from console.audit
          where tenant = $1 and ($2::timestamptz is null or at < $2) order by at desc limit $3`,
        [user.tenant, q.before ?? null, q.limit],
      ),
      this.pool.query('select subject, requested_by, ticket, erased_at from console.erasures where tenant = $1 order by erased_at desc limit $2', [
        user.tenant,
        q.limit,
      ]),
    ]);
    return {
      reveals: audit.rows.map((r) => ({ auditId: r.audit_id, subject: r.subject, eventId: r.revealed, actor: r.actor, role: r.role, reason: r.reason, at: r.at })),
      erasures: erasures.rows.map((r) => ({ subject: r.subject, requestedBy: r.requested_by, ticket: r.ticket, at: r.erased_at })),
    };
  }

  @Get('overview')
  @Requires('events:read')
  async overview(@CurrentUser() user: User) {
    const { rows } = await this.pool.query(
      `select
         (select count(*) from console.events where tenant = $1 and appended_at > now() - interval '15 minutes')::int as events,
         (select count(*) from console.events where tenant = $1 and appended_at > now() - interval '15 minutes' and data->>'outcome' = 'failure')::int as failures,
         (select count(*) from console.detections where tenant = $1 and appended_at > now() - interval '15 minutes')::int as detections,
         (select count(*) from console.quarantine where (claimed->>'tenant' = $1 or claimed->>'tenant' is null) and first_seen > now() - interval '15 minutes')::int as quarantined,
         (select count(distinct subject) from console.events where tenant = $1 and appended_at > now() - interval '15 minutes')::int as subjects`,
      [user.tenant],
    );
    return { windowMinutes: 15, ...rows[0] };
  }

  /** Cluster-level view: offsets and ownership only, no tenant data. */
  @Get('pipeline')
  pipelineView() {
    return this.pipeline.view() ?? { at: null, partitions: [], members: [], rates: [] };
  }

  @Sse('stream')
  stream(@CurrentUser() user: User): Observable<MessageEvent> {
    const visible = (item: LiveItem) => {
      if (item.kind === 'quarantine') return can(user, 'quarantine:read') && (item.tenant === user.tenant || item.tenant === null);
      if (item.kind === 'audit') return can(user, 'audit:read') && item.tenant === user.tenant;
      return item.tenant === user.tenant;
    };
    // Coalesce into one message per 250 ms: under load the browser gets a
    // bounded number of messages, not one per record.
    const changes = this.live.items.pipe(
      filter(visible),
      bufferTime(250, undefined, 500),
      filter((items) => items.length > 0),
      map((items): MessageEvent => ({ type: 'changes', data: items })),
    );
    const ping = interval(15_000).pipe(map((): MessageEvent => ({ type: 'ping', data: {} })));
    return merge(changes, ping);
  }
}

function eventRow(r: Record<string, unknown> & { data: Record<string, unknown> }) {
  return {
    id: r.id,
    subject: r.subject,
    type: r.type,
    producer: r.producer,
    kid: r.kid,
    ts: r.ts,
    appendedAt: r.appended_at,
    partition: r.partition,
    offset: String(r.offset),
    outcome: r.data.outcome,
    method: r.data.method,
    failure: r.data.failure,
    ipToken: r.data.ipToken,
    geo: r.data.geo,
    sealed: r.sealed,
    erased: r.erased,
  };
}


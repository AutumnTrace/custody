import { Module } from '@nestjs/common';
import { KeyWrapper, PG_POOL, PlatformModule, SETTINGS, SubjectVault, type ServiceSettings } from '@custody/platform';
import type pg from 'pg';
import { ApiController } from './api.ts';
import { AuthGuard, SessionController, Sessions, type StoredUser } from './auth.ts';
import { LiveFeed, PipelineSampler } from './live.ts';
import { OutboxRelay } from './outbox.ts';
import { Projector } from './projector.ts';

export interface ConsoleSecrets {
  kek: string;
  sessionKey: string;
  users: StoredUser[];
}

@Module({
  imports: [PlatformModule.forService('console')],
  controllers: [SessionController, ApiController],
  providers: [
    {
      provide: Sessions,
      inject: [SETTINGS],
      useFactory: (s: ServiceSettings<ConsoleSecrets>) => new Sessions(s.secrets.users, s.secrets.sessionKey),
    },
    {
      provide: SubjectVault,
      inject: [SETTINGS, PG_POOL],
      // A short TTL: the console reveals rarely, and an erasure must win quickly.
      useFactory: (s: ServiceSettings<ConsoleSecrets>, pool: pg.Pool) => new SubjectVault(pool, new KeyWrapper(s.secrets.kek), { cacheSize: 1000, cacheTtlMs: 10_000 }),
    },
    AuthGuard,
    Projector,
    LiveFeed,
    PipelineSampler,
    OutboxRelay,
  ],
})
export class ConsoleModule {}

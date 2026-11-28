import 'reflect-metadata';
import { startService } from '@custody/platform';
import { IngestModule } from './ingest.module.ts';

await startService(IngestModule, { bodyLimit: 1024 * 1024 });

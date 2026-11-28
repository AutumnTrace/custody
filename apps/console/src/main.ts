import 'reflect-metadata';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import cookie from '@fastify/cookie';
import fastifyStatic from '@fastify/static';
import { startService } from '@custody/platform';
import { ConsoleModule } from './console.module.ts';

await startService(ConsoleModule, {
  configure: async (app) => {
    await app.register(cookie as never);
    // In containers the console also serves the built web app, so the UI and
    // the API share an origin and the session cookie can stay SameSite=Strict.
    const web = process.env.WEB_DIST ? resolve(process.env.WEB_DIST) : null;
    if (web && existsSync(web)) {
      // Tabs are a query parameter (?tab=events), so / is the only page and
      // no history fallback is needed.
      await app.register(fastifyStatic as never, { root: web, prefix: '/', wildcard: false });
    }
  },
});

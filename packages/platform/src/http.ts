import helmet from '@fastify/helmet';
import { Catch, ConsoleLogger, HttpException, type ArgumentsHost, type ExceptionFilter, type INestApplication, type Type } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { FastifyAdapter, type NestFastifyApplication } from '@nestjs/platform-fastify';
import { Readiness, SETTINGS } from './platform.module.ts';
import type { ServiceSettings } from './settings.ts';

/** HTTP errors as JSON; a `retryAfter` field in the body also becomes a Retry-After header. */
@Catch(HttpException)
class HttpErrorFilter implements ExceptionFilter {
  catch(error: HttpException, host: ArgumentsHost) {
    const reply = host.switchToHttp().getResponse<{ header(k: string, v: string): unknown; status(n: number): { send(b: unknown): unknown } }>();
    const status = error.getStatus();
    const body = error.getResponse();
    if (typeof body === 'object' && body !== null && 'retryAfter' in body) reply.header('retry-after', String((body as { retryAfter: number }).retryAfter));
    reply.status(status).send(typeof body === 'string' ? { statusCode: status, message: body } : body);
  }
}

export interface HttpOptions {
  bodyLimit?: number;
  configure?: (app: NestFastifyApplication) => Promise<void> | void;
}

/**
 * Starts a service on Fastify with security headers, JSON logs when
 * LOG_FORMAT=json, and graceful shutdown on SIGTERM/SIGINT. Binds to
 * 127.0.0.1 unless HOST says otherwise.
 */
export async function startService(module: Type<unknown>, options: HttpOptions = {}): Promise<INestApplication> {
  const logger = new ConsoleLogger({ json: process.env.LOG_FORMAT === 'json', colors: process.env.LOG_FORMAT !== 'json' });
  const app = await NestFactory.create<NestFastifyApplication>(
    module,
    new FastifyAdapter({ bodyLimit: options.bodyLimit ?? 256 * 1024, trustProxy: false }),
    { logger },
  );
  await app.register(helmet as never, { contentSecurityPolicy: false });
  app.useGlobalFilters(new HttpErrorFilter());
  app.enableShutdownHooks();
  await options.configure?.(app);
  const settings = app.get<ServiceSettings>(SETTINGS);
  await app.listen(settings.httpPort, process.env.HOST ?? '127.0.0.1');
  app.get(Readiness).markStarted();
  logger.log(`${settings.service} ${settings.instanceId} listening on ${settings.httpPort}`, 'Bootstrap');
  return app;
}

// Creates the database, the two service roles (with the passwords from the
// secrets directory) and applies infra/postgres/*.sql in order, once each.
//
// Connects as DATABASE_ADMIN_URL, or as postgres@$PGHOST:$PGPORT with the
// password from DATABASE_ADMIN_PASSWORD_FILE (none: trust auth, as in local dev).
// Usage: node --conditions=source tools/migrate.ts [--reset]

import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import pg from 'pg';
import { readServiceSecrets } from '@custody/platform/kafka-client';

const port = process.env.PGPORT ?? '5432';
const host = process.env.PGHOST ?? '127.0.0.1';
const passwordFile = process.env.DATABASE_ADMIN_PASSWORD_FILE;
const password = passwordFile ? `:${encodeURIComponent(readFileSync(passwordFile, 'utf8').trim())}` : '';
const adminUrl = process.env.DATABASE_ADMIN_URL ?? `postgres://postgres${password}@${host}:${port}/postgres`;
const database = process.env.PGDATABASE ?? 'custody';
const reset = process.argv.includes('--reset');

const roles = (['ingest', 'console'] as const).map((s) => readServiceSecrets<{ postgres: { user: string; password: string } }>(s).postgres);

const server = new pg.Client({ connectionString: adminUrl });
await server.connect();
try {
  if (reset) await server.query(`drop database if exists ${server.escapeIdentifier(database)} with (force)`);
  const exists = await server.query('select 1 from pg_database where datname = $1', [database]);
  if (exists.rowCount === 0) {
    await server.query(`create database ${server.escapeIdentifier(database)}`);
    console.log(`created database ${database}`);
  }
  for (const { user, password } of roles) {
    const role = server.escapeIdentifier(user);
    const found = await server.query('select 1 from pg_roles where rolname = $1', [user]);
    await server.query(
      `${found.rowCount === 0 ? 'create' : 'alter'} role ${role} login password ${server.escapeLiteral(password)} nosuperuser nocreatedb nocreaterole`,
    );
  }
} finally {
  await server.end();
}

const url = new URL(adminUrl);
url.pathname = `/${database}`;
const db = new pg.Client({ connectionString: url.toString() });
await db.connect();
try {
  await db.query('create table if not exists public.schema_migrations (name text primary key, applied_at timestamptz not null default now())');
  await db.query('revoke all on schema public from public');
  const dir = resolve('infra/postgres');
  for (const file of readdirSync(dir).filter((f) => f.endsWith('.sql')).sort()) {
    const done = await db.query('select 1 from public.schema_migrations where name = $1', [file]);
    if (done.rowCount) continue;
    await db.query('begin');
    try {
      await db.query(readFileSync(join(dir, file), 'utf8'));
      await db.query('insert into public.schema_migrations (name) values ($1)', [file]);
      await db.query('commit');
      console.log(`applied ${file}`);
    } catch (err) {
      await db.query('rollback');
      throw err;
    }
  }
  console.log(`database ${database} is up to date`);
} finally {
  await db.end();
}

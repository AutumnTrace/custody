// Runs the built services side by side with prefixed logs.
//
//   node tools/dev.ts                    ingest, one detector, console
//   node tools/dev.ts --detectors 3      three detector instances in one group
//
// Build first (pnpm build). Kafka and Postgres must be up and provisioned.

import { spawn, type ChildProcess } from 'node:child_process';
import { createWriteStream, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';

const { values } = parseArgs({ options: { detectors: { type: 'string', default: '1' }, quiet: { type: 'boolean', default: false } } });
const detectors = Math.max(1, Number(values.detectors));

const services: { name: string; entry: string; env: Record<string, string> }[] = [
  { name: 'ingest', entry: 'apps/ingest/dist/main.js', env: { PORT: '4100', INSTANCE_ID: 'ingest-1' } },
  ...Array.from({ length: detectors }, (_, i) => ({
    name: `detector-${i + 1}`,
    entry: 'apps/detector/dist/main.js',
    env: { PORT: String(4200 + i), INSTANCE_ID: `detector-${i + 1}` },
  })),
  { name: 'console', entry: 'apps/console/dist/main.js', env: { PORT: '4300', INSTANCE_ID: 'console-1', WEB_DIST: 'apps/web/dist' } },
];

mkdirSync(resolve('.data/logs'), { recursive: true });
const width = Math.max(...services.map((s) => s.name.length));
const children: ChildProcess[] = [];

for (const s of services) {
  const child = spawn(process.execPath, [s.entry], { env: { ...process.env, ...s.env }, stdio: ['ignore', 'pipe', 'pipe'] });
  const log = createWriteStream(resolve(`.data/logs/${s.name}.log`));
  const prefix = `[${s.name.padEnd(width)}] `;
  const relay = (chunk: Buffer) => {
    log.write(chunk);
    if (!values.quiet) for (const line of chunk.toString().split(/\r?\n/)) if (line.trim()) process.stdout.write(prefix + line + '\n');
  };
  child.stdout!.on('data', relay);
  child.stderr!.on('data', relay);
  child.on('exit', (code, signal) => process.stdout.write(`${prefix}exited with ${code ?? signal}\n`));
  children.push(child);
}

const stop = () => {
  for (const c of children) c.kill('SIGTERM');
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

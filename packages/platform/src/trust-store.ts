import { readFileSync, statSync, unwatchFile, watchFile } from 'node:fs';
import { join } from 'node:path';
import { TrustRegistry } from '@custody/envelope';
import { secretsDir } from './kafka-client.ts';

/**
 * The trust registry from `<secrets>/shared/trust.json`, reloaded when the
 * file changes so a key rotation or revocation takes effect without a
 * restart. A file that fails to parse is ignored and the last good registry
 * stays in force: a broken edit must not leave consumers trusting nothing,
 * or worse, everything.
 */
export class TrustStore {
  private registry: TrustRegistry;
  private readonly file: string;
  private loadedMtime = 0;
  private readonly onError: (err: unknown) => void;

  constructor(file = join(secretsDir(), 'shared', 'trust.json'), onError: (err: unknown) => void = (e) => console.error('trust.json reload failed:', e)) {
    this.file = file;
    this.onError = onError;
    this.registry = this.read();
    watchFile(this.file, { interval: 2000, persistent: false }, () => this.reload());
  }

  get current(): TrustRegistry {
    return this.registry;
  }

  reload(): boolean {
    try {
      const mtime = statSync(this.file).mtimeMs;
      if (mtime === this.loadedMtime) return false;
      this.registry = this.read();
      return true;
    } catch (err) {
      this.onError(err);
      return false;
    }
  }

  close(): void {
    unwatchFile(this.file);
  }

  private read(): TrustRegistry {
    const mtime = statSync(this.file).mtimeMs;
    const registry = TrustRegistry.fromDocument(JSON.parse(readFileSync(this.file, 'utf8')));
    this.loadedMtime = mtime;
    return registry;
  }
}

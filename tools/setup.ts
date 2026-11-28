// Generates every secret the stack needs into a secrets directory, split per
// service so each process (and each compose container) mounts only its own:
//
//   shared/    ca.pem, trust.json (public signing keys + producer policy)
//   broker/    TLS keystore, rendered server.properties, SCRAM bootstrap list
//   admin/     Kafka admin credentials for provisioning (topics + ACLs)
//   ingest/    service.json: Kafka login, signing key, KEK, pepper, tenant key hashes
//   detector/  service.json: Kafka login, signing key
//   console/   service.json: Kafka login, signing key, KEK, session key, users
//   postgres/  the database superuser password (compose only; migrations)
//   demo/      plaintext tenant API keys and console logins for tools and tests
//
// Usage: node tools/setup.ts [--out .secrets] [--force]
// Re-running without --force keeps existing secrets.

import { createHash, generateKeyPairSync, randomBytes, scryptSync, webcrypto } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import 'reflect-metadata';
import * as x509 from '@peculiar/x509';

const { values: args } = parseArgs({
  options: {
    out: { type: 'string', default: process.env.SECRETS_DIR ?? '.secrets' },
    force: { type: 'boolean', default: false },
  },
});

const out = resolve(args.out!);
if (existsSync(join(out, 'shared', 'trust.json')) && !args.force) {
  console.log(`secrets already exist in ${out} (use --force to regenerate)`);
  process.exit(0);
}
if (args.force) rmSync(out, { recursive: true, force: true });

x509.cryptoProvider.set(webcrypto as never);

const hex = (n: number) => randomBytes(n).toString('hex');
const b64 = (n: number) => randomBytes(n).toString('base64');
// The top directory is 0700, so other users on the host can't get in. Each
// subdirectory is bind-mounted on its own into a container that runs as a
// different uid, so the files inside have to be readable there.
mkdirSync(out, { recursive: true, mode: 0o700 });
const write = (path: string, body: string) => {
  const full = join(out, path);
  mkdirSync(join(full, '..'), { recursive: true, mode: 0o755 });
  writeFileSync(full, body, { mode: 0o644 });
};
const toPem = (der: ArrayBuffer, label: string) =>
  `-----BEGIN ${label}-----\n${Buffer.from(der).toString('base64').replace(/.{64}/g, '$&\n').trimEnd()}\n-----END ${label}-----\n`;

// ---------------------------------------------------------------- TLS
const ecdsa = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const signingAlgorithm = { name: 'ECDSA', hash: 'SHA-256' } as const;
const now = new Date();
const inDays = (d: number) => new Date(now.getTime() + d * 86_400_000);

const caKeys = await webcrypto.subtle.generateKey(ecdsa, true, ['sign', 'verify']);
const caCert = await x509.X509CertificateGenerator.createSelfSigned({
  serialNumber: hex(8),
  name: 'CN=custody dev CA',
  notBefore: now,
  notAfter: inDays(825),
  signingAlgorithm,
  keys: caKeys as webcrypto.CryptoKeyPair,
  extensions: [
    new x509.BasicConstraintsExtension(true, 0, true),
    new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
    await x509.SubjectKeyIdentifierExtension.create(caKeys.publicKey as webcrypto.CryptoKey),
  ],
});

const brokerKeys = await webcrypto.subtle.generateKey(ecdsa, true, ['sign', 'verify']);
const brokerCert = await x509.X509CertificateGenerator.create({
  serialNumber: hex(8),
  subject: 'CN=kafka',
  issuer: caCert.subject,
  notBefore: now,
  notAfter: inDays(397),
  signingAlgorithm,
  publicKey: brokerKeys.publicKey as webcrypto.CryptoKey,
  signingKey: caKeys.privateKey as webcrypto.CryptoKey,
  extensions: [
    new x509.BasicConstraintsExtension(false, undefined, true),
    new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
    new x509.ExtendedKeyUsageExtension([x509.ExtendedKeyUsage.serverAuth, x509.ExtendedKeyUsage.clientAuth]),
    new x509.SubjectAlternativeNameExtension([
      { type: 'dns', value: 'localhost' },
      { type: 'dns', value: 'kafka' },
      { type: 'ip', value: '127.0.0.1' },
    ]),
    await x509.AuthorityKeyIdentifierExtension.create(caKeys.publicKey as webcrypto.CryptoKey),
  ],
});

const caPem = caCert.toString('pem') + '\n';
const brokerKeyPem = toPem(await webcrypto.subtle.exportKey('pkcs8', brokerKeys.privateKey as webcrypto.CryptoKey), 'PRIVATE KEY');
write('shared/ca.pem', caPem);
// Kafka's PEM keystore wants the private key followed by the certificate chain.
write('broker/broker.pem', brokerKeyPem + brokerCert.toString('pem') + '\n' + caPem);
write('broker/ca.pem', caPem);

// ---------------------------------------------------------------- Kafka principals
// Hex passwords: the SCRAM bootstrap syntax [name=x,password=y] has no escaping.
const kafkaUsers = {
  admin: hex(24),
  controller: hex(24),
  'svc-ingest': hex(24),
  'svc-detector': hex(24),
  'svc-console': hex(24),
};
const clusterId = randomBytes(16).toString('base64url');

write(
  'broker/scram.txt',
  Object.entries(kafkaUsers)
    .filter(([name]) => name !== 'controller')
    .map(([name, pw]) => `SCRAM-SHA-512=[name=${name},password=${pw}]`)
    .join('\n') + '\n',
);
write('broker/cluster-id', clusterId + '\n');

type Target = { secrets: string; dataDir: string; listeners: string; advertised: string; protocolMap: string; interBroker: string };
const targets: Record<string, Target> = {
  native: {
    secrets: out.replaceAll('\\', '/'),
    dataDir: resolve('.data/kafka').replaceAll('\\', '/'),
    listeners: 'CLIENTS://127.0.0.1:9094,CONTROLLER://127.0.0.1:9093',
    advertised: 'CLIENTS://127.0.0.1:9094',
    protocolMap: 'CLIENTS:SASL_SSL,CONTROLLER:SASL_PLAINTEXT',
    interBroker: 'CLIENTS',
  },
  compose: {
    secrets: '/secrets',
    dataDir: '/var/lib/kafka/data',
    listeners: 'INTERNAL://:9092,EXTERNAL://:9094,CONTROLLER://localhost:9093',
    advertised: 'INTERNAL://kafka:9092,EXTERNAL://127.0.0.1:9094',
    protocolMap: 'INTERNAL:SASL_SSL,EXTERNAL:SASL_SSL,CONTROLLER:SASL_PLAINTEXT',
    interBroker: 'INTERNAL',
  },
};

const template = readFileSync(resolve('infra/kafka/server.properties.template'), 'utf8');
for (const [name, t] of Object.entries(targets)) {
  const rendered = template
    .replaceAll('{{SECRETS}}', name === 'compose' ? '/secrets' : `${t.secrets}/broker`)
    .replaceAll('{{DATA_DIR}}', t.dataDir)
    .replaceAll('{{LISTENERS}}', t.listeners)
    .replaceAll('{{ADVERTISED}}', t.advertised)
    .replaceAll('{{PROTOCOL_MAP}}', t.protocolMap)
    .replaceAll('{{INTER_BROKER}}', t.interBroker)
    .replaceAll('{{INTER_BROKER_LC}}', t.interBroker.toLowerCase())
    .replaceAll(
      '{{CLIENT_LISTENER_JAAS}}',
      t.protocolMap
        .split(',')
        .map((entry) => entry.split(':') as [string, string])
        .filter(([name, protocol]) => protocol === 'SASL_SSL' && name !== t.interBroker)
        .map(([name]) => `listener.name.${name.toLowerCase()}.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;`)
        .join('\n'),
    )
    .replaceAll('{{CONTROLLER_PASSWORD}}', kafkaUsers.controller)
    .replaceAll('{{ADMIN_PASSWORD}}', kafkaUsers.admin);
  write(`broker/server.${name}.properties`, rendered);
}
write('admin/ca.pem', caPem);
write('admin/admin.json', JSON.stringify({ kafka: { username: 'admin', password: kafkaUsers.admin } }, null, 2));

// ---------------------------------------------------------------- signing keys
// One Ed25519 key per producing service. The trust registry is what every
// consumer loads: which key may sign which event types.
const day = now.toISOString().slice(0, 10).replaceAll('-', '');
const producers = {
  ingest: ['signin.attempted'],
  detector: ['detection.raised'],
  console: ['subject.erased', 'pii.revealed'],
} as const;

const signing: Record<string, { kid: string; privateKeyPem: string }> = {};
const trust: { kid: string; producer: string; types: readonly string[]; publicKeyPem: string; notBefore: string; revokedAt: string | null }[] = [];
for (const [producer, types] of Object.entries(producers)) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const kid = `${producer}-${day}-${hex(3)}`;
  signing[producer] = { kid, privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
  trust.push({
    kid,
    producer,
    types,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    notBefore: new Date(now.getTime() - 60_000).toISOString(),
    revokedAt: null,
  });
}
write('shared/trust.json', JSON.stringify({ keys: trust }, null, 2) + '\n');

// ---------------------------------------------------------------- tenants and users
const tenants = ['northwind', 'contoso'];
const tenantKeys = Object.fromEntries(tenants.map((t) => [t, `ck_${t}_${randomBytes(24).toString('base64url')}`]));
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

const scrypt = (password: string) => {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$16384$8$1$${salt.toString('base64')}$${hash.toString('base64')}`;
};
const people = [
  { email: 'ana@northwind.test', name: 'Ana Popescu', tenant: 'northwind', role: 'analyst' },
  { email: 'ivan@northwind.test', name: 'Ivan Ceban', tenant: 'northwind', role: 'investigator' },
  { email: 'pia@northwind.test', name: 'Pia Lungu', tenant: 'northwind', role: 'privacy-officer' },
  { email: 'ola@contoso.test', name: 'Ola Nord', tenant: 'contoso', role: 'investigator' },
] as const;
const logins = people.map((p) => ({ ...p, password: randomBytes(9).toString('base64url') }));

const kek = b64(32);
write(
  'ingest/service.json',
  JSON.stringify(
    {
      kafka: { username: 'svc-ingest', password: kafkaUsers['svc-ingest'] },
      signing: signing.ingest,
      kek,
      pepper: b64(32),
      postgres: { user: 'custody_ingest', password: hex(24) },
      tenants: Object.fromEntries(Object.entries(tenantKeys).map(([t, k]) => [t, sha256(k)])),
    },
    null,
    2,
  ),
);
write(
  'detector/service.json',
  JSON.stringify({ kafka: { username: 'svc-detector', password: kafkaUsers['svc-detector'] }, signing: signing.detector }, null, 2),
);
write(
  'console/service.json',
  JSON.stringify(
    {
      kafka: { username: 'svc-console', password: kafkaUsers['svc-console'] },
      signing: signing.console,
      kek,
      sessionKey: b64(32),
      postgres: { user: 'custody_console', password: hex(24) },
      users: logins.map(({ password, ...u }) => ({ ...u, passwordHash: scrypt(password) })),
    },
    null,
    2,
  ),
);
// The Postgres superuser password, for the compose database and migrations.
write('postgres/admin-password', hex(24));
write('demo/tenants.json', JSON.stringify(tenantKeys, null, 2));
write('demo/logins.json', JSON.stringify(logins, null, 2));

console.log(`secrets written to ${out}`);
console.log('console logins (also in demo/logins.json):');
for (const l of logins) console.log(`  ${l.role.padEnd(16)} ${l.email.padEnd(22)} ${l.password}`);

export { canonicalize, CanonicalError } from './canonical.ts';
export { open, seal, sealingAad, signEnvelope, signingInput, uuidv7, verifySignature } from './crypto.ts';
export * from './schema.ts';
export { TrustRegistry, type TrustDocument, type TrustedKey } from './trust.ts';
export {
  REJECTIONS,
  verifyRecord,
  WindowedDedupe,
  type Coordinates,
  type DedupeStore,
  type InboundRecord,
  type Rejection,
  type RecordHeader,
  type Verdict,
  type VerifyPolicy,
} from './verify.ts';

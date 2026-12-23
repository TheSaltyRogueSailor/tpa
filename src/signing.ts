import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/**
 * Server mandate signatures (Ed25519) with key ids for rotation.
 *
 * The signed message is domain-separated and binds the key id:
 *   "TPA-MANDATE-SIG/1\n" + keyId + "\n" + canonicalTpaMandate(mandate)
 * Only the active key signs. Any configured verification key (active or retired)
 * may verify, so outstanding mandates survive a rotation until they expire.
 *
 * Hybrid post-quantum signatures (sigVersion "hybrid-v1", optional):
 * When a post-quantum ML-DSA-65 (FIPS 204) key is configured, every new mandate
 * signature also carries an ML-DSA-65 signature over the same canonical mandate,
 * bound to the classical key id, the classical signature bytes, the PQ key id
 * and the sigVersion:
 *   "TPA-MANDATE-PQ-SIG/1\n" + sigVersion + "\n" + ed25519KeyId + "\n" + ed25519Signature
 *     + "\n" + pqKeyId + "\n" + canonicalTpaMandate(mandate)
 * Verification of a hybrid record requires BOTH signatures to verify. A record
 * with no sigVersion and no PQ fields is a legacy Ed25519-only record and
 * verifies exactly as before. Any partial, unknown or inconsistent combination
 * is refused (fail closed). Binding the classical signature into the PQ message
 * means the two halves cannot be recombined across records.
 */
export const TPA_MANDATE_SIGNATURE_ALGORITHM = "Ed25519" as const;
export const TPA_MANDATE_PQ_SIGNATURE_ALGORITHM = "ML-DSA-65" as const;
export const TPA_HYBRID_SIG_VERSION = "hybrid-v1" as const;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
/** ML-DSA-65 signatures are 3309 bytes: 4412 base64url characters. */
const PQ_SIGNATURE = /^[A-Za-z0-9_-]{4412}$/;

export type TpaMandatePqSignature = { sigVersion: typeof TPA_HYBRID_SIG_VERSION; pqKeyId: string; pqAlgorithm: typeof TPA_MANDATE_PQ_SIGNATURE_ALGORITHM; pqSignature: string };

export type TpaMandateSignature = { keyId: string; algorithm: typeof TPA_MANDATE_SIGNATURE_ALGORITHM; signature: string } & Partial<TpaMandatePqSignature>;

/** A stored or presented signature record. Hybrid fields are optional so legacy rows stay valid. */
export type TpaMandateSignatureRecord = {
  keyId: string; algorithm: string; signature: string;
  sigVersion?: string | null; pqKeyId?: string | null; pqAlgorithm?: string | null; pqSignature?: string | null;
};

export type TpaMandateVerifyFailure = "unknown_key" | "bad_signature" | "pq_missing" | "pq_unknown_key" | "pq_bad_signature" | "unsupported_sig_version" | "legacy_not_allowed";

/**
 * Post-quantum keys use @noble/post-quantum (pure JS, runs on the supported Node 22,
 * whose node:crypto has no ML-DSA). Key encodings, base64:
 *   private: the 32-byte ML-DSA seed (what the key generator writes), or the 4032-byte
 *            expanded secret key
 *   public:  the 1952-byte raw public key
 */
export type TpaPqPrivateKey = Uint8Array | string;
export type TpaPqPublicKey = Uint8Array | string;

export type TpaMandateSigner = {
  readonly activeKeyId: string;
  readonly keyIds: readonly string[];
  sign(canonicalMandate: string): TpaMandateSignature;
  /** Returns a reason when the signature does not verify, otherwise null. */
  /** True when new signatures are hybrid (an ML-DSA-65 signing key is configured). */
  readonly hybrid: boolean;
  readonly pqKeyIds: readonly string[];
  verify(canonicalMandate: string, signature: TpaMandateSignatureRecord): null | TpaMandateVerifyFailure;
  /** Public keys only (SPKI DER, base64), safe to publish for third-party verification. */
  publicKeys(): Record<string, string>;
  /** ML-DSA-65 public keys only (raw, base64), safe to publish. */
  pqPublicKeys(): Record<string, string>;
};

function message(keyId: string, canonical: string): Buffer {
  return Buffer.from(`TPA-MANDATE-SIG/1\n${keyId}\n${canonical}`, "utf8");
}

function pqMessage(sigVersion: string, keyId: string, classicalSignature: string, pqKeyId: string, canonical: string): Buffer {
  return Buffer.from(`TPA-MANDATE-PQ-SIG/1\n${sigVersion}\n${keyId}\n${classicalSignature}\n${pqKeyId}\n${canonical}`, "utf8");
}

function pqBytes(value: Uint8Array | string): Uint8Array {
  if (typeof value !== "string") return value;
  const text = value.trim();
  if (text.includes("BEGIN")) throw new Error("TPA post-quantum keys must be base64 raw ML-DSA-65 key bytes, not PEM.");
  return new Uint8Array(Buffer.from(text, "base64"));
}

function asPqSecretKey(value: TpaPqPrivateKey): Uint8Array {
  const bytes = pqBytes(value);
  if (bytes.length === ml_dsa65.lengths.seed) return ml_dsa65.keygen(bytes).secretKey;
  if (bytes.length === ml_dsa65.lengths.secretKey) return bytes;
  throw new Error("TPA post-quantum mandate signing key must be a 32-byte ML-DSA-65 seed or 4032-byte secret key (base64).");
}

function asPqPublicKey(value: TpaPqPublicKey): Uint8Array {
  const bytes = pqBytes(value);
  if (bytes.length !== ml_dsa65.lengths.publicKey) throw new Error("TPA post-quantum mandate verification keys must be a 1952-byte raw ML-DSA-65 public key (base64).");
  return bytes;
}

const present = (value: unknown): boolean => value !== undefined && value !== null && value !== "";

function asPrivateKey(value: KeyObject | string): KeyObject {
  const key = typeof value === "string" ? createPrivateKey(value.includes("BEGIN") ? value : { key: Buffer.from(value, "base64"), format: "der", type: "pkcs8" }) : value;
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") throw new Error("TPA mandate signing key must be an Ed25519 private key.");
  return key;
}

function asPublicKey(value: KeyObject | string): KeyObject {
  const key = typeof value === "string" ? createPublicKey(value.includes("BEGIN") ? value : { key: Buffer.from(value, "base64"), format: "der", type: "spki" }) : value;
  const publicKey = key.type === "private" ? createPublicKey(key) : key;
  if (publicKey.type !== "public" || publicKey.asymmetricKeyType !== "ed25519") throw new Error("TPA mandate verification keys must be Ed25519 public keys.");
  return publicKey;
}

export function createTpaMandateSigner(config: {
  activeKeyId: string;
  privateKey: KeyObject | string;
  /** Additional (for example retired) verification keys by key id. */
  verificationKeys?: Record<string, KeyObject | string>;
  /** Optional ML-DSA-65 key. When set, new signatures are hybrid-v1. */
  pq?: {
    activeKeyId: string;
    privateKey: TpaPqPrivateKey;
    verificationKeys?: Record<string, TpaPqPublicKey>;
  };
  /**
   * Refuse legacy Ed25519-only records. Turn on only after every outstanding
   * mandate was issued as hybrid, otherwise pending legacy mandates are refused.
   */
  requireHybrid?: boolean;
}): TpaMandateSigner {
  if (!KEY_ID.test(config.activeKeyId)) throw new Error("Invalid TPA mandate signing key id.");
  const privateKey = asPrivateKey(config.privateKey);
  const keys = new Map<string, KeyObject>([[config.activeKeyId, createPublicKey(privateKey)]]);
  for (const [keyId, value] of Object.entries(config.verificationKeys ?? {})) {
    if (!KEY_ID.test(keyId)) throw new Error("Invalid TPA mandate verification key id.");
    const publicKey = asPublicKey(value);
    const existing = keys.get(keyId);
    if (existing && !existing.equals(publicKey)) throw new Error("Conflicting TPA mandate keys share one key id.");
    keys.set(keyId, publicKey);
  }

  let pqPrivateKey: Uint8Array | undefined;
  let pqActiveKeyId: string | undefined;
  const pqKeys = new Map<string, Uint8Array>();
  if (config.pq) {
    if (!KEY_ID.test(config.pq.activeKeyId)) throw new Error("Invalid TPA post-quantum mandate signing key id.");
    pqPrivateKey = asPqSecretKey(config.pq.privateKey);
    pqActiveKeyId = config.pq.activeKeyId;
    pqKeys.set(pqActiveKeyId, ml_dsa65.getPublicKey(pqPrivateKey));
    for (const [keyId, value] of Object.entries(config.pq.verificationKeys ?? {})) {
      if (!KEY_ID.test(keyId)) throw new Error("Invalid TPA post-quantum mandate verification key id.");
      const publicKey = asPqPublicKey(value);
      const existing = pqKeys.get(keyId);
      if (existing && !Buffer.from(existing).equals(Buffer.from(publicKey))) throw new Error("Conflicting TPA post-quantum mandate keys share one key id.");
      pqKeys.set(keyId, publicKey);
    }
  }
  const requireHybrid = config.requireHybrid === true;
  if (requireHybrid && pqKeys.size === 0) throw new Error("TPA requireHybrid needs at least one ML-DSA-65 verification key.");

  return {
    activeKeyId: config.activeKeyId,
    keyIds: [...keys.keys()],
    hybrid: !!pqPrivateKey,
    pqKeyIds: [...pqKeys.keys()],
    sign(canonical) {
      const classical = { keyId: config.activeKeyId, algorithm: TPA_MANDATE_SIGNATURE_ALGORITHM, signature: sign(null, message(config.activeKeyId, canonical), privateKey).toString("base64url") };
      if (!pqPrivateKey || !pqActiveKeyId) return classical;
      const pqSignature = Buffer.from(ml_dsa65.sign(pqMessage(TPA_HYBRID_SIG_VERSION, classical.keyId, classical.signature, pqActiveKeyId, canonical), pqPrivateKey)).toString("base64url");
      return { ...classical, sigVersion: TPA_HYBRID_SIG_VERSION, pqKeyId: pqActiveKeyId, pqAlgorithm: TPA_MANDATE_PQ_SIGNATURE_ALGORITHM, pqSignature };
    },
    verify(canonical, value) {
      // Classical half: unchanged legacy check.
      const publicKey = keys.get(value.keyId);
      if (!publicKey || value.algorithm !== TPA_MANDATE_SIGNATURE_ALGORITHM) return "unknown_key";
      if (!SIGNATURE.test(value.signature)) return "bad_signature";
      try { if (!verify(null, message(value.keyId, canonical), publicKey, Buffer.from(value.signature, "base64url"))) return "bad_signature"; }
      catch { return "bad_signature"; }

      const pqFieldsPresent = present(value.pqKeyId) || present(value.pqAlgorithm) || present(value.pqSignature);
      if (!present(value.sigVersion)) {
        // PQ fields without a version tag are inconsistent: refuse rather than guess.
        if (pqFieldsPresent) return "unsupported_sig_version";
        return requireHybrid ? "legacy_not_allowed" : null;
      }
      if (value.sigVersion !== TPA_HYBRID_SIG_VERSION) return "unsupported_sig_version";
      if (!present(value.pqSignature) || !present(value.pqKeyId)) return "pq_missing";
      if (value.pqAlgorithm !== TPA_MANDATE_PQ_SIGNATURE_ALGORITHM) return "pq_bad_signature";
      const pqPublicKey = pqKeys.get(value.pqKeyId!);
      if (!pqPublicKey) return "pq_unknown_key";
      const pqSignature = value.pqSignature!;
      if (!PQ_SIGNATURE.test(pqSignature)) return "pq_bad_signature";
      try {
        return ml_dsa65.verify(new Uint8Array(Buffer.from(pqSignature, "base64url")), pqMessage(value.sigVersion, value.keyId, value.signature, value.pqKeyId!, canonical), pqPublicKey) ? null : "pq_bad_signature";
      } catch { return "pq_bad_signature"; }
    },
    publicKeys() {
      return Object.fromEntries([...keys].map(([keyId, key]) => [keyId, key.export({ format: "der", type: "spki" }).toString("base64")]));
    },
    pqPublicKeys() {
      return Object.fromEntries([...pqKeys].map(([keyId, key]) => [keyId, Buffer.from(key).toString("base64")]));
    },
  };
}

/**
 * Environment loader. Returns undefined when signing is not configured (checkout
 * mandates are then refused). Values come from the host secret manager:
 *   TPA_MANDATE_SIGNING_KEY_ID   active key id, e.g. "tpa-2026-10"
 *   TPA_MANDATE_SIGNING_KEY      Ed25519 private key: PKCS#8 PEM, or base64 PKCS#8 DER
 *   TPA_MANDATE_VERIFY_KEYS      optional retired keys: "kid1=<base64 SPKI DER>,kid2=<...>"
 * Optional post-quantum hybrid signing (ML-DSA-65). Only active when both are set:
 *   TPA_MANDATE_PQ_SIGNING_KEY_ID  active PQ key id, e.g. "tpa-pq-2026-12"
 *   TPA_MANDATE_PQ_SIGNING_KEY     ML-DSA-65 private key: base64 32-byte seed (or 4032-byte secret key)
 *   TPA_MANDATE_PQ_VERIFY_KEYS     optional retired PQ public keys: "kid=<base64 raw 1952-byte key>,..."
 *   TPA_MANDATE_REQUIRE_HYBRID     "true" refuses legacy Ed25519-only records
 * Generate a dev/test PQ key with
 *   node scripts/generate-pq-mandate-signing-key.mjs <keyId> /secure/path/pq-key.b64
 */
export function tpaMandateSignerFromEnv(environment: NodeJS.ProcessEnv = process.env): TpaMandateSigner | undefined {
  const keyId = environment.TPA_MANDATE_SIGNING_KEY_ID;
  const privateKey = environment.TPA_MANDATE_SIGNING_KEY;
  if (!keyId || !privateKey) return undefined;
  const verificationKeys = parseKeyList(environment.TPA_MANDATE_VERIFY_KEYS, "TPA_MANDATE_VERIFY_KEYS");
  const pqKeyId = environment.TPA_MANDATE_PQ_SIGNING_KEY_ID;
  const pqPrivateKey = environment.TPA_MANDATE_PQ_SIGNING_KEY;
  if (!!pqKeyId !== !!pqPrivateKey) throw new Error("TPA_MANDATE_PQ_SIGNING_KEY_ID and TPA_MANDATE_PQ_SIGNING_KEY must be set together.");
  const pqVerificationKeys = parseKeyList(environment.TPA_MANDATE_PQ_VERIFY_KEYS, "TPA_MANDATE_PQ_VERIFY_KEYS");
  const pq = pqKeyId && pqPrivateKey
    ? { activeKeyId: pqKeyId, privateKey: pqPrivateKey.trim(), verificationKeys: pqVerificationKeys }
    : undefined;
  const requireHybrid = environment.TPA_MANDATE_REQUIRE_HYBRID === "true";
  return createTpaMandateSigner({ activeKeyId: keyId, privateKey: privateKey.replace(/\\n/g, "\n"), verificationKeys, ...(pq ? { pq } : {}), requireHybrid });
}

function parseKeyList(value: string | undefined, name: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const entry of (value ?? "").split(",").map(item => item.trim()).filter(Boolean)) {
    const separator = entry.indexOf("=");
    if (separator < 1) throw new Error(`${name} entries must be keyId=base64.`);
    result[entry.slice(0, separator)] = entry.slice(separator + 1);
  }
  return result;
}

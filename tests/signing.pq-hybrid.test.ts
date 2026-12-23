/**
 * Hybrid post-quantum mandate signatures (Ed25519 + ML-DSA-65, sigVersion "hybrid-v1").
 * Keys are generated in memory per run (dev/test only) and never written or committed.
 */
import { generateKeyPairSync } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { canonicalTpaMandate } from "../src/domain.js";
import { createTpaMandateSigner, tpaMandateSignerFromEnv, TPA_HYBRID_SIG_VERSION } from "../src/signing.js";

const ed = generateKeyPairSync("ed25519");
const pq = ml_dsa65.keygen();
const otherPq = ml_dsa65.keygen();

const legacySigner = createTpaMandateSigner({ activeKeyId: "ed-1", privateKey: ed.privateKey });
const hybridSigner = createTpaMandateSigner({ activeKeyId: "ed-1", privateKey: ed.privateKey, pq: { activeKeyId: "pq-1", privateKey: pq.secretKey } });
const strictSigner = createTpaMandateSigner({ activeKeyId: "ed-1", privateKey: ed.privateKey, pq: { activeKeyId: "pq-1", privateKey: pq.secretKey }, requireHybrid: true });

const MANDATE = canonicalTpaMandate({
  type: "TPA-mandate", version: "2.0", action: "transfer-authorization-pilot", issuerUserId: 1, currency: "USD",
  paymentNetwork: "internal-usd-pilot", amountBaseUnits: "1250", recipient: "user:42", feeBaseUnits: "0",
  nonce: "ab".repeat(32), issuedAt: 1_800_000_000, expires: 1_800_000_300, scope: "single_use",
  ledgerDomain: "dingdong-tpa/rootstock-testnet/attestation-v2",
});
const TAMPERED = MANDATE.replace('"1250"', '"9999"');

describe("hybrid post-quantum mandate signatures", () => {
  it("signs hybrid-v1 and verifies both halves", () => {
    const signed = hybridSigner.sign(MANDATE);
    expect(signed.algorithm).toBe("Ed25519");
    expect(signed.sigVersion).toBe(TPA_HYBRID_SIG_VERSION);
    expect(signed.pqAlgorithm).toBe("ML-DSA-65");
    expect(signed.pqKeyId).toBe("pq-1");
    expect(signed.pqSignature).toHaveLength(4412);
    expect(hybridSigner.verify(MANDATE, signed)).toBeNull();
    expect(TAMPERED).not.toBe(MANDATE);
  });

  it("rejects a tampered payload", () => {
    const signed = hybridSigner.sign(MANDATE);
    expect(hybridSigner.verify(TAMPERED, signed)).toBe("bad_signature");
    // Re-sign the tampered payload classically with the real Ed25519 key: the PQ half must still refuse it.
    const resigned = legacySigner.sign(TAMPERED);
    expect(hybridSigner.verify(TAMPERED, { ...resigned, sigVersion: signed.sigVersion, pqKeyId: signed.pqKeyId, pqAlgorithm: signed.pqAlgorithm, pqSignature: signed.pqSignature })).toBe("pq_bad_signature");
  });

  it("rejects a stripped PQ signature", () => {
    const signed = hybridSigner.sign(MANDATE);
    const { pqSignature: _s, pqKeyId: _k, pqAlgorithm: _a, ...stripped } = signed;
    expect(hybridSigner.verify(MANDATE, stripped)).toBe("pq_missing");
    // Stripping the version tag too, but leaving PQ fields, is inconsistent and refused.
    const { sigVersion: _v, ...untagged } = signed;
    expect(hybridSigner.verify(MANDATE, untagged)).toBe("unsupported_sig_version");
    // Fully downgraded to legacy form passes only while legacy is allowed; requireHybrid refuses it.
    const { sigVersion: _v2, ...legacyForm } = stripped;
    expect(hybridSigner.verify(MANDATE, legacyForm)).toBeNull();
    expect(strictSigner.verify(MANDATE, legacyForm)).toBe("legacy_not_allowed");
    expect(strictSigner.verify(MANDATE, signed)).toBeNull();
  });

  it("rejects a forged or swapped PQ signature", () => {
    const signed = hybridSigner.sign(MANDATE);
    const forged = Buffer.from(ml_dsa65.sign(new TextEncoder().encode("anything"), otherPq.secretKey)).toString("base64url");
    expect(hybridSigner.verify(MANDATE, { ...signed, pqSignature: forged })).toBe("pq_bad_signature");
    const flipped = signed.pqSignature!.slice(0, 10) + (signed.pqSignature![10] === "A" ? "B" : "A") + signed.pqSignature!.slice(11);
    expect(hybridSigner.verify(MANDATE, { ...signed, pqSignature: flipped })).toBe("pq_bad_signature");
    expect(hybridSigner.verify(MANDATE, { ...signed, pqSignature: "AAAA" })).toBe("pq_bad_signature");
    expect(hybridSigner.verify(MANDATE, { ...signed, pqKeyId: "pq-unknown" })).toBe("pq_unknown_key");
    expect(hybridSigner.verify(MANDATE, { ...signed, pqAlgorithm: "ML-DSA-44" })).toBe("pq_bad_signature");
    expect(hybridSigner.verify(MANDATE, { ...signed, sigVersion: "hybrid-v2" })).toBe("unsupported_sig_version");
    // A PQ half made for another record cannot be paired with this classical signature.
    const other = hybridSigner.sign(TAMPERED);
    expect(hybridSigner.verify(MANDATE, { ...signed, pqSignature: other.pqSignature })).toBe("pq_bad_signature");
  });

  it("rejects a broken classical half even when the PQ half is valid", () => {
    const signed = hybridSigner.sign(MANDATE);
    const attacker = createTpaMandateSigner({ activeKeyId: "ed-1", privateKey: generateKeyPairSync("ed25519").privateKey });
    const bad = attacker.sign(MANDATE);
    expect(hybridSigner.verify(MANDATE, { ...signed, signature: bad.signature })).toBe("bad_signature");
  });

  it("still verifies legacy Ed25519-only records", () => {
    const legacy = legacySigner.sign(MANDATE);
    expect(legacy.sigVersion).toBeUndefined();
    expect(legacySigner.verify(MANDATE, legacy)).toBeNull();
    expect(hybridSigner.verify(MANDATE, legacy)).toBeNull();
    expect(hybridSigner.verify(MANDATE, { ...legacy, sigVersion: null, pqKeyId: null, pqAlgorithm: null, pqSignature: null })).toBeNull();
    expect(hybridSigner.verify(TAMPERED, legacy)).toBe("bad_signature");
  });

  it("verifies hybrid records made by a retired PQ key listed for verification", () => {
    const old = createTpaMandateSigner({ activeKeyId: "ed-1", privateKey: ed.privateKey, pq: { activeKeyId: "pq-old", privateKey: otherPq.secretKey } });
    const signed = old.sign(MANDATE);
    const rotated = createTpaMandateSigner({ activeKeyId: "ed-1", privateKey: ed.privateKey, pq: { activeKeyId: "pq-1", privateKey: pq.secretKey, verificationKeys: { "pq-old": otherPq.publicKey } } });
    expect(rotated.verify(MANDATE, signed)).toBeNull();
    expect(hybridSigner.verify(MANDATE, signed)).toBe("pq_unknown_key");
  });

  it("loads PQ settings from the environment and stays legacy without them", () => {
    const base = { TPA_MANDATE_SIGNING_KEY_ID: "ed-1", TPA_MANDATE_SIGNING_KEY: ed.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64") };
    const plain = tpaMandateSignerFromEnv(base)!;
    expect(plain.hybrid).toBe(false);
    expect(plain.sign(MANDATE).sigVersion).toBeUndefined();
    const hybrid = tpaMandateSignerFromEnv({ ...base, TPA_MANDATE_PQ_SIGNING_KEY_ID: "pq-1", TPA_MANDATE_PQ_SIGNING_KEY: Buffer.from(pq.secretKey).toString("base64") })!;
    expect(hybrid.hybrid).toBe(true);
    const signed = hybrid.sign(MANDATE);
    expect(signed.sigVersion).toBe("hybrid-v1");
    expect(hybrid.verify(MANDATE, signed)).toBeNull();
    expect(Object.keys(hybrid.pqPublicKeys())).toEqual(["pq-1"]);
    expect(() => tpaMandateSignerFromEnv({ ...base, TPA_MANDATE_PQ_SIGNING_KEY_ID: "pq-1" })).toThrow();
    // An Ed25519 key is refused where an ML-DSA-65 key is expected.
    expect(() => tpaMandateSignerFromEnv({ ...base, TPA_MANDATE_PQ_SIGNING_KEY_ID: "pq-1", TPA_MANDATE_PQ_SIGNING_KEY: base.TPA_MANDATE_SIGNING_KEY })).toThrow();
  });
});

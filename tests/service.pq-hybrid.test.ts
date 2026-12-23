/**
 * Hybrid post-quantum mandate signatures through the real service and memory evidence store:
 * create, passkey approve, consume, and tampering with the stored PQ half.
 * Synthetic local keys only (generated in memory, dev/test).
 */
import { generateKeyPairSync } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { describe, expect, it } from "vitest";
import { createTpaAuthority } from "../src/config.js";
import type { TpaCheckoutInput } from "../src/domain.js";
import { createTpaService } from "../src/service.js";
import { createTpaMandateSigner } from "../src/signing.js";
import { createMemoryTpaPersistence } from "../scripts/demo/memory-store.js";
import { syntheticAuthenticator } from "./support/authenticator.js";

async function fixture(options: { hybrid: boolean; requireHybrid?: boolean }) {
  const origin = "https://tpa-pq.example.test";
  const rpID = "tpa-pq.example.test";
  const owner = { principalId: 1, sessionHash: "a".repeat(64), owner: true as const };
  const context = { owner, headers: { origin } };
  const memory = createMemoryTpaPersistence({ ownerIds: [owner.principalId] });
  const edKey = generateKeyPairSync("ed25519").privateKey;
  const signer = createTpaMandateSigner({
    activeKeyId: "ed-pq-test", privateKey: edKey,
    ...(options.hybrid ? { pq: { activeKeyId: "pq-test", privateKey: ml_dsa65.keygen().secretKey } } : {}),
    ...(options.requireHybrid ? { requireHybrid: true } : {}),
  });
  const service = createTpaService({ store: memory.store, evidence: memory.evidence, signer, authority: createTpaAuthority({ enabled: true, origin, rpID }) });
  const device = syntheticAuthenticator(origin, rpID);
  const registration = await service.registrationOptions(context, { label: "Synthetic PQ credential", consent: true });
  await service.registrationVerify(context, { ceremonyId: registration.ceremonyId, response: device.register(registration.options.challenge) });
  const checkout: TpaCheckoutInput = {
    currency: "USD", recipient: "user:42", merchant: { id: "pq-store", name: "Synthetic PQ store" },
    items: [{ sku: "MUG-01", qty: 2, unitPriceBaseUnits: "750" }, { sku: "TEE-02", qty: 1, unitPriceBaseUnits: "1500" }],
    shipping: { method: "standard", costBaseUnits: "500" }, taxBaseUnits: "280", totalBaseUnits: "3780",
  };
  async function approved() {
    const intent = await service.createIntent(context, { ...checkout, consent: true });
    const prompt = await service.authenticationOptions(context, { intentId: intent.id, consent: true });
    await service.authorize(context, { intentId: intent.id, ceremonyId: prompt.ceremonyId, response: device.assert(prompt.options.challenge), consent: true });
    return intent;
  }
  return { context, service, memory, checkout, approved, signer };
}

describe("hybrid PQ signatures in the service flow (memory evidence)", () => {
  it("stores a hybrid-v1 signature and completes approval and consumption", async () => {
    const f = await fixture({ hybrid: true });
    const intent = await f.approved();
    const stored = f.memory.tamper.signatures.get(intent.id)!;
    expect(stored.sigVersion).toBe("hybrid-v1");
    expect(stored.pqAlgorithm).toBe("ML-DSA-65");
    expect(stored.pqSignature).toHaveLength(4412);
    await expect(f.service.consume(f.context, { intentId: intent.id, consent: true, checkout: f.checkout })).resolves.toMatchObject({ consumed: true });
  });

  it("refuses consumption when the stored PQ half is stripped but the hybrid marker remains", async () => {
    const f = await fixture({ hybrid: true });
    const intent = await f.approved();
    const stored = f.memory.tamper.signatures.get(intent.id)!;
    f.memory.tamper.signatures.set(intent.id, { ...stored, pqSignature: null, pqKeyId: null, pqAlgorithm: null });
    await expect(f.service.consume(f.context, { intentId: intent.id, consent: true, checkout: f.checkout })).rejects.toMatchObject({ code: "mandate_signature_invalid", reason: "pq_missing" });
  });

  it("refuses consumption when the stored PQ half is forged", async () => {
    const f = await fixture({ hybrid: true });
    const intent = await f.approved();
    const other = await f.approved();
    const stored = f.memory.tamper.signatures.get(intent.id)!;
    const foreign = f.memory.tamper.signatures.get(other.id)!;
    f.memory.tamper.signatures.set(intent.id, { ...stored, pqSignature: foreign.pqSignature });
    await expect(f.service.consume(f.context, { intentId: intent.id, consent: true, checkout: f.checkout })).rejects.toMatchObject({ code: "mandate_signature_invalid", reason: "pq_bad_signature" });
  });

  it("still accepts legacy Ed25519-only records under a hybrid signer unless requireHybrid is set", async () => {
    const legacy = await fixture({ hybrid: false });
    const intent = await legacy.approved();
    expect(legacy.memory.tamper.signatures.get(intent.id)!.sigVersion).toBeUndefined();
    await expect(legacy.service.consume(legacy.context, { intentId: intent.id, consent: true, checkout: legacy.checkout })).resolves.toMatchObject({ consumed: true });
  });
});

/**
 * Hybrid post-quantum mandate signatures persisted in real MySQL/MariaDB (migration 0004).
 * Opt-in like the other SQL suites: set TPA_TEST_DATABASE_URL to a disposable schema.
 * Keys are generated in memory per run (dev/test only).
 */
import { generateKeyPairSync } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { drizzle } from "drizzle-orm/mysql2";
import mysql from "mysql2/promise";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createTpaAuthority } from "../src/config.js";
import type { TpaCheckoutInput } from "../src/domain.js";
import { createTpaEvidenceStore } from "../src/evidence.js";
import { createMinimalOwnerAdapter } from "../src/host/minimal-owner.js";
import { tpaSchema } from "../src/schema.js";
import { createTpaService, type TpaService } from "../src/service.js";
import { createTpaMandateSigner } from "../src/signing.js";
import { createTpaStore } from "../src/store.js";
import { syntheticAuthenticator, type SyntheticAuthenticator } from "./support/authenticator.js";
import { resetTpaSchema } from "./support/schema.js";

const DATABASE_URL = process.env.TPA_TEST_DATABASE_URL;
const ORIGIN = "https://tpa.example.test";
const RP_ID = "tpa.example.test";
const owner = { principalId: 1, sessionHash: "a".repeat(64), owner: true as const };
const ctx = { owner, headers: { origin: ORIGIN } };
const CHECKOUT: TpaCheckoutInput = {
  currency: "USD", recipient: "user:42", merchant: { id: "acme-store", name: "Acme Store" },
  items: [{ sku: "MUG-01", qty: 2, unitPriceBaseUnits: "750" }],
  shipping: { method: "standard", costBaseUnits: "500" }, taxBaseUnits: "0", totalBaseUnits: "2000",
};
const ORDER = { ...CHECKOUT, consent: true as const };

let pool: mysql.Pool;
let device: SyntheticAuthenticator;
const edKey = generateKeyPairSync("ed25519").privateKey;
const pqKey = ml_dsa65.keygen().secretKey;
const hybridSigner = () => createTpaMandateSigner({ activeKeyId: "ed-sql", privateKey: edKey, pq: { activeKeyId: "pq-sql", privateKey: pqKey } });
const legacySigner = () => createTpaMandateSigner({ activeKeyId: "ed-sql", privateKey: edKey });

function build(signer: ReturnType<typeof createTpaMandateSigner>): TpaService {
  const host = createMinimalOwnerAdapter(async () => drizzle(pool, { schema: tpaSchema, mode: "default" }) as never);
  return createTpaService({ store: createTpaStore(host), evidence: createTpaEvidenceStore(host), signer, authority: createTpaAuthority({ enabled: true, origin: ORIGIN, rpID: RP_ID }) });
}
async function authorized(service: TpaService) {
  const intent: any = await service.createIntent(ctx, ORDER);
  const started = await service.authenticationOptions(ctx, { intentId: intent.id, consent: true });
  await service.authorize(ctx, { intentId: intent.id, ceremonyId: started.ceremonyId, response: device.assert(started.options.challenge), consent: true });
  return intent;
}
const consume = (service: TpaService, intentId: string) => service.consume(ctx, { intentId, consent: true, checkout: CHECKOUT });

describe.skipIf(!DATABASE_URL)("Hybrid PQ mandate signatures in real SQL (migration 0004)", () => {
  beforeAll(async () => { pool = mysql.createPool({ uri: DATABASE_URL!, connectionLimit: 4 }); });
  afterAll(async () => { await pool?.end(); });
  beforeEach(async () => {
    await resetTpaSchema(pool);
    const service = build(legacySigner());
    device = syntheticAuthenticator(ORIGIN, RP_ID);
    const reg = await service.registrationOptions(ctx, { label: "Synthetic SQL credential", consent: true });
    await service.registrationVerify(ctx, { ceremonyId: reg.ceremonyId, response: device.register(reg.options.challenge) });
  });

  it("stores both halves and the hybrid marker, and consumes normally", async () => {
    const service = build(hybridSigner());
    const intent = await authorized(service);
    const [[marker]]: any = await pool.query("SELECT sigVersion FROM tpa_mandate_signatures WHERE intentId = ?", [intent.id]);
    const [pqRows]: any = await pool.query("SELECT sigVersion, pqKeyId, pqAlgorithm, pqSignature FROM tpa_mandate_pq_signatures WHERE intentId = ?", [intent.id]);
    expect(marker.sigVersion).toBe("hybrid-v1");
    expect(pqRows).toHaveLength(1);
    expect(pqRows[0]).toMatchObject({ sigVersion: "hybrid-v1", pqKeyId: "pq-sql", pqAlgorithm: "ML-DSA-65" });
    expect(pqRows[0].pqSignature).toHaveLength(4412);
    await expect(consume(service, intent.id)).resolves.toMatchObject({ intent: { state: "consumed" } });
  });

  it("refuses when the PQ row is deleted, even if the marker is also cleared", async () => {
    const service = build(hybridSigner());
    const a = await authorized(service);
    await pool.query("DELETE FROM tpa_mandate_pq_signatures WHERE intentId = ?", [a.id]);
    await expect(consume(service, a.id)).rejects.toMatchObject({ code: "mandate_signature_invalid", reason: "pq_missing" });
    const b = await authorized(service);
    await pool.query("DELETE FROM tpa_mandate_pq_signatures WHERE intentId = ?", [b.id]);
    await pool.query("UPDATE tpa_mandate_signatures SET sigVersion = NULL WHERE intentId = ?", [b.id]);
    // Fully downgraded at the database level: accepted only while legacy is allowed.
    await expect(consume(service, b.id)).resolves.toMatchObject({ intent: { state: "consumed" } });
    const strict = build(createTpaMandateSigner({ activeKeyId: "ed-sql", privateKey: edKey, pq: { activeKeyId: "pq-sql", privateKey: pqKey }, requireHybrid: true }));
    const c = await authorized(service);
    await pool.query("DELETE FROM tpa_mandate_pq_signatures WHERE intentId = ?", [c.id]);
    await pool.query("UPDATE tpa_mandate_signatures SET sigVersion = NULL WHERE intentId = ?", [c.id]);
    await expect(consume(strict, c.id)).rejects.toMatchObject({ code: "mandate_signature_invalid", reason: "legacy_not_allowed" });
  });

  it("refuses a forged stored PQ signature", async () => {
    const service = build(hybridSigner());
    const a = await authorized(service);
    const b = await authorized(service);
    await pool.query("UPDATE tpa_mandate_pq_signatures SET pqSignature = (SELECT s FROM (SELECT pqSignature AS s FROM tpa_mandate_pq_signatures WHERE intentId = ?) x) WHERE intentId = ?", [b.id, a.id]);
    await expect(consume(service, a.id)).rejects.toMatchObject({ code: "mandate_signature_invalid", reason: "pq_bad_signature" });
  });

  it("legacy Ed25519-only rows (no marker, no PQ row) still verify under a hybrid-capable signer", async () => {
    const legacy = build(legacySigner());
    const intent = await authorized(legacy);
    const [[marker]]: any = await pool.query("SELECT sigVersion FROM tpa_mandate_signatures WHERE intentId = ?", [intent.id]);
    expect(marker.sigVersion).toBeNull();
    await expect(consume(build(hybridSigner()), intent.id)).resolves.toMatchObject({ intent: { state: "consumed" } });
  });
});

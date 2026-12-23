#!/usr/bin/env node
/**
 * Generates an ML-DSA-65 (FIPS 204) post-quantum mandate signing key for a NEW key id,
 * used alongside the Ed25519 key for hybrid-v1 mandate signatures.
 * Writes the 32-byte ML-DSA seed as base64 to a 0600 file (never printed); only the
 * key id and PUBLIC key are printed. Load the private key into the host secret manager
 * as TPA_MANDATE_PQ_SIGNING_KEY, then delete the file. Never commit it.
 * Uses @noble/post-quantum, so it runs on the supported Node 22.
 *
 * Usage: node scripts/generate-pq-mandate-signing-key.mjs <keyId> <output-private-key-file>
 */
import { randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const [keyId, output] = process.argv.slice(2);
if (!keyId || !/^[A-Za-z0-9._-]{1,64}$/.test(keyId) || !output) throw new Error("Usage: generate-pq-mandate-signing-key.mjs <keyId> <output-file>");
if (existsSync(output)) throw new Error("Refusing to overwrite an existing file.");
const seed = randomBytes(32);
const { publicKey } = ml_dsa65.keygen(seed);
writeFileSync(output, seed.toString("base64") + "\n", { mode: 0o600, flag: "wx" });
console.log("TPA_MANDATE_PQ_SIGNING_KEY_ID=" + keyId);
console.log("public key (for TPA_MANDATE_PQ_VERIFY_KEYS after rotation): " + keyId + "=" + Buffer.from(publicKey).toString("base64"));
console.log("private key written to " + output + " (mode 0600); load it into your secret manager, then delete the file.");

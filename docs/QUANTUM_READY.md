# TPA Shopper/Sentinel: quantum ready status

This document describes what "quantum ready" means for TPA today, what is protected with post-quantum signatures, what is not yet, and the upgrade path. It uses the terms "quantum ready" and "post-quantum signatures" on purpose. They deliberately avoid absolute claims of being immune to quantum attacks.

## Summary

- **Post-quantum now:** the TPA server's mandate signatures, which are the server's signed attestation over each approval record (the canonical mandate that Proof of Permission commits to, including the Rootstock testnet attestation domains `dingdong-tpa/rootstock-testnet/attestation-v2`, `dingdong-tpa/rootstock-testnet/attestation-v3` and `dingdong-tpa/checkout-binding/attestation-v3.1`). When post-quantum signing is configured, each new mandate is signed twice: with the existing Ed25519 key and with an ML-DSA-65 key (NIST FIPS 204). This is the hybrid signature version `hybrid-v1`.
- **Not post-quantum yet:** device passkeys (WebAuthn), Rootstock and vault chain signatures, Visa TAP agent signatures, and TLS at the hosting edge. See below.

Hybrid signing is off unless an ML-DSA-65 key is configured. Nothing is deployed by this change.

## How hybrid-v1 works

- Classical half (unchanged): Ed25519 over `"TPA-MANDATE-SIG/1\n" + keyId + "\n" + canonicalMandate`.
- Post-quantum half: ML-DSA-65 over `"TPA-MANDATE-PQ-SIG/1\n" + "hybrid-v1" + "\n" + keyId + "\n" + ed25519Signature + "\n" + pqKeyId + "\n" + canonicalMandate`. Binding the classical signature into the post-quantum message means the two halves of different records cannot be recombined.
- Verification: a record tagged `sigVersion: "hybrid-v1"` is accepted only if **both** halves verify. A record with no `sigVersion` and no post-quantum fields is a legacy Ed25519-only record and verifies exactly as before. Unknown versions, post-quantum fields without a version tag, a missing post-quantum half, an unknown post-quantum key id, or a bad post-quantum signature are all refused.
- Library: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8.1 (MIT), pure JavaScript ML-DSA-65. It was chosen because the project supports Node 22, and Node 22's built-in `node:crypto` does not offer ML-DSA (Node 24 does). Note that noble describes itself as self-audited, not independently audited.
- Storage (migration `0005_tpa_pq_hybrid_signatures.sql`, additive): the post-quantum half goes in a new table `tpa_mandate_pq_signatures`, and a nullable `sigVersion` marker column is added to `tpa_mandate_signatures`. Both are written in the same transaction as the Ed25519 signature. If the post-quantum row is deleted later, the marker stays and the record is refused (`pq_missing`).
- Downgrade limit: someone with direct database write access could delete the post-quantum row **and** clear the marker, making the record look legacy. Setting `TPA_MANDATE_REQUIRE_HYBRID=true` refuses legacy records and closes that path. Turn it on only after every outstanding mandate was issued as hybrid, because mandates live at most a few minutes.

## Configuration

Keys are loaded from the environment (host secret manager), the same way as the existing Ed25519 key. No private key is committed.

```
TPA_MANDATE_PQ_SIGNING_KEY_ID=tpa-pq-example-key-id
TPA_MANDATE_PQ_SIGNING_KEY=<base64 32-byte ML-DSA-65 seed from the secret manager>
# TPA_MANDATE_PQ_VERIFY_KEYS=old-pq-key-id=<base64 raw 1952-byte public key>
# TPA_MANDATE_REQUIRE_HYBRID=true
```

Generate a dev/test key (writes a 0600 file, prints only the public key):

```
node scripts/generate-pq-mandate-signing-key.mjs <keyId> /secure/path/pq-key.b64
```

## What is not post-quantum yet, and why

| Layer | Algorithm today | Why it is not changed here |
|---|---|---|
| Device passkeys (Proof of Person and Proof of Presence) | WebAuthn ES256 (ECDSA P-256) | The keys live in the user's phone, platform authenticator or security key. Only Apple, Google, Microsoft and key makers can move passkeys to post-quantum algorithms. |
| Rootstock chain signatures and the TPA vault | secp256k1 ECDSA (transactions, EIP-712 vault approvals by the Sentinel and passkey) | Changing on-chain signature checks needs Rootstock protocol support and a vault contract upgrade. The vault contract verifies secp256k1 signatures on chain. |
| TPALedger attestation records on chain | Recorder transactions signed with secp256k1 | Same dependency on Rootstock. The server-side mandate signature that backs the attestation is the part covered by hybrid-v1. |
| Visa TAP agent signatures (Shopper agent identity) | Ed25519, defined by the Visa TAP specification | The format is set by that specification and by the agents that sign. |
| TLS in transit | TLS terminated by Render's managed edge | TPA servers use plain `node:http` behind the host. Render controls which TLS key exchange groups its edge offers. |

A hybrid signature protects the server's record of the approval. It does not make the passkey or the chain transaction post-quantum.

## TLS and hybrid key exchange (X25519MLKEM768)

- The TPA HTTP servers (`scripts/sentinel-server.ts`, `sentinel-public/server.ts`, `public-demo/server.ts`, `scripts/dashboard-server.ts`) create plain HTTP servers. In deployment, Render terminates TLS at its edge, so there is no TLS code in this repo to change.
- The installed OpenSSL 3.5 supports ML-KEM, so a Node process that terminated TLS itself could offer the hybrid group `X25519MLKEM768`. That does not apply while Render terminates TLS.
- Outbound HTTPS calls from Node (for example to RPC or Pyth endpoints) use Node's TLS client defaults, which depend on the Node and OpenSSL version on the host.
- Action: ask Render whether its edge negotiates X25519MLKEM768, and record the answer. No code or deploy config was changed.

## Upgrade path

1. Apply migration 0005 in a reviewed migration job (local and test schemas only for now).
2. Generate an ML-DSA-65 key, store it in the secret manager, and set the two PQ variables in a non-production environment first.
3. Run the hybrid test suites, then let existing legacy mandates expire (minutes).
4. Set `TPA_MANDATE_REQUIRE_HYBRID=true` to refuse legacy Ed25519-only records.
5. Track platform passkey support for post-quantum algorithms and adopt it when Apple, Google and the WebAuthn stack support it.
6. Track Rootstock and Ethereum work on post-quantum accounts and signature verification, and plan a vault contract upgrade when a supported path exists.
7. Confirm hybrid TLS key exchange at the hosting edge.

## Tests

- `tests/signing.pq-hybrid.test.ts`: hybrid sign and verify, tampered payload, stripped post-quantum half, forged or swapped post-quantum half, broken classical half, legacy records, key rotation, environment loading.
- `tests/service.pq-hybrid.test.ts`: the same through the real service with memory evidence.
- `tests/signing.pq-hybrid.sql.test.ts`: real SQL storage of both halves, deleted post-quantum row, downgrade with `requireHybrid`, forged stored post-quantum signature, legacy rows.

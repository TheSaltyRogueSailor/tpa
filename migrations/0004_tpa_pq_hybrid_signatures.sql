-- Hybrid post-quantum mandate signatures (ML-DSA-65 alongside Ed25519). Additive only;
-- apply after 0001_tpa_mandate_hardening.sql in a reviewed migration job.
-- Legacy rows have no row here and keep verifying as Ed25519-only.
-- No keys are stored here, only signature bytes and public key ids.

CREATE TABLE IF NOT EXISTS tpa_mandate_pq_signatures (
  intentId VARCHAR(64) NOT NULL,
  userId BIGINT NOT NULL,
  sigVersion VARCHAR(16) NOT NULL,
  pqKeyId VARCHAR(64) NOT NULL,
  pqAlgorithm VARCHAR(16) NOT NULL,
  pqSignature VARCHAR(8192) NOT NULL,
  createdAtMs BIGINT NOT NULL,
  PRIMARY KEY (intentId)
) ENGINE=InnoDB;

-- Marker written in the same transaction as a hybrid signature. If the PQ row is
-- later deleted, the marker remains and verification refuses the record (pq_missing)
-- instead of treating it as legacy.
ALTER TABLE tpa_mandate_signatures ADD COLUMN sigVersion VARCHAR(16) NULL;

CREATE TABLE IF NOT EXISTS preconsultas (
  id BIGSERIAL PRIMARY KEY,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  auth_tag TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'nueva',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE preconsultas ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'nueva';
CREATE INDEX IF NOT EXISTS preconsultas_created_at_idx ON preconsultas (created_at DESC);

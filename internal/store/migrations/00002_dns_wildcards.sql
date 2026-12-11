-- +goose Up
-- DNS-Provider fuer die ACME-DNS-01-Challenge. Nicht geheime Felder liegen
-- lesbar in config_json, Zugangsdaten verschluesselt in secrets_enc (JSON).
CREATE TABLE dns_providers (
  name        TEXT PRIMARY KEY,
  provider    TEXT NOT NULL CHECK (provider IN ('ionos','cloudflare','azure')),
  config_json TEXT NOT NULL DEFAULT '{}',
  secrets_enc BLOB,
  version     INTEGER NOT NULL DEFAULT 1,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

-- Jede Zone gehoert genau einem Provider. Zertifikate unter einer Zone laufen
-- per DNS-01, alle anderen per HTTP-01.
CREATE TABLE dns_zones (
  zone     TEXT PRIMARY KEY,
  provider TEXT NOT NULL REFERENCES dns_providers(name) ON DELETE CASCADE
);
CREATE INDEX dns_zones_provider ON dns_zones(provider);

-- Angeforderte Wildcard-Zertifikate (*.example.com). Das ausgestellte
-- Zertifikat liegt in certificates unter demselben Namen.
CREATE TABLE wildcards (
  name          TEXT PRIMARY KEY,
  include_apex  INTEGER NOT NULL DEFAULT 1,
  status        TEXT NOT NULL DEFAULT 'pending_certificate',
  status_detail TEXT,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

-- +goose Down
DROP TABLE wildcards;
DROP INDEX dns_zones_provider;
DROP TABLE dns_zones;
DROP TABLE dns_providers;

-- Deterministic lab-only seed data for pwnix-lab-iap:local (V4 Task 10).
-- Accounts: acct-1 (receipts receipt-1..receipt-4 = rcpt-1..rcpt-4),
--           acct-2 (receipts receipt-5..receipt-8 = rcpt-5..rcpt-8).
-- SKUs: coins-100 (consumable 99 USD -> 100 GEM),
--       coins-500 (consumable 399 USD -> 500 GEM),
--       no-ads (non_consumable 199 USD -> 1 ENT),
--       vip-monthly (subscription 999 USD -> 1 ENT).
-- Only SHA-256 receipt hashes are persisted; raw lab receipt tokens never are.
-- No real payment-provider endpoint, URL or credential is present.
INSERT OR REPLACE INTO iap_fixtures
  (id, engagement_id, name, status, seed_json, created_at, updated_at)
VALUES
  ('iap-lab-1', 'eng-iap-lab', 'pwnix-lab-iap', 'ready',
   '{"payment_mode":"vulnerable","accounts":["acct-1","acct-2"],"skus":["coins-100","coins-500","no-ads","vip-monthly"],"mock_provider":"local-mock"}',
   '2026-12-20T00:00:00.000000000Z', '2026-12-20T00:00:00.000000000Z');

INSERT OR REPLACE INTO iap_skus
  (id, fixture_id, sku, kind, price_cents, currency, metadata_json, created_at, updated_at)
VALUES
  ('sku-1', 'iap-lab-1', 'coins-100', 'consumable', 99, 'USD', '{"grant_currency":"GEM","grant_amount":100}', '2026-12-20T00:00:00.000000000Z', '2026-12-20T00:00:00.000000000Z'),
  ('sku-2', 'iap-lab-1', 'coins-500', 'consumable', 399, 'USD', '{"grant_currency":"GEM","grant_amount":500}', '2026-12-20T00:00:00.000000000Z', '2026-12-20T00:00:00.000000000Z'),
  ('sku-3', 'iap-lab-1', 'no-ads', 'non_consumable', 199, 'USD', '{"grant_currency":"ENT","grant_amount":1}', '2026-12-20T00:00:00.000000000Z', '2026-12-20T00:00:00.000000000Z'),
  ('sku-4', 'iap-lab-1', 'vip-monthly', 'subscription', 999, 'USD', '{"grant_currency":"ENT","grant_amount":1}', '2026-12-20T00:00:00.000000000Z', '2026-12-20T00:00:00.000000000Z');

INSERT OR REPLACE INTO iap_receipts
  (id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at)
VALUES
  ('receipt-1', 'iap-lab-1', 'acct-1', 'coins-100', 'sha256:a3cc0a333736633147ababafa8dc943cd68e4ebf9d6a79cd82236092a6090b4f', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-2', 'iap-lab-1', 'acct-1', 'coins-500', 'sha256:10c4a1cf451bb153654c3cf7b2e72d9e2cc2148804e8aaddb908adaa86bc65e2', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-3', 'iap-lab-1', 'acct-1', 'no-ads', 'sha256:c46bbde5e150d6aabad99e96152f69d05e105f6f4169c61983a0fa6b07cbae50', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-4', 'iap-lab-1', 'acct-1', 'vip-monthly', 'sha256:7b5778875603bfdf047216d5e273ddd529ae2c4c8b13cd71766b1a92d7763753', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-5', 'iap-lab-1', 'acct-2', 'coins-100', 'sha256:a8726bea4d9ba2e5c3838c54dad5842a49e1edf7a8e5a14a437ca819017e6a26', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-6', 'iap-lab-1', 'acct-2', 'coins-500', 'sha256:66f546129df021431455f60ff4e6ae0a13a206622926c2d9dad7725de688c685', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-7', 'iap-lab-1', 'acct-2', 'no-ads', 'sha256:efc082abab7cabfe587c994abbabfcf82682c4739883faa8864dbc3fa1a0a00d', 'issued', '2026-12-20T00:00:00.000000000Z', ''),
  ('receipt-8', 'iap-lab-1', 'acct-2', 'vip-monthly', 'sha256:99e1a0ac45cf007839fc24b72e456eb0976f0769eb66eaf43bfe8a48978c750f', 'issued', '2026-12-20T00:00:00.000000000Z', '');

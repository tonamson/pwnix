-- +goose Up
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_packets_per_second INTEGER NOT NULL DEFAULT 100;
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_packet_burst INTEGER NOT NULL DEFAULT 200;
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_connections_per_minute INTEGER NOT NULL DEFAULT 60;
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_connection_burst INTEGER NOT NULL DEFAULT 10;
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_max_concurrent INTEGER NOT NULL DEFAULT 2;
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_dns_queries_per_minute INTEGER NOT NULL DEFAULT 60;
ALTER TABLE rate_limit_settings ADD COLUMN default_l3_dns_burst INTEGER NOT NULL DEFAULT 10;
ALTER TABLE engagement_policies ADD COLUMN l3_gateway_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_max_packets_per_second INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_max_packet_burst INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_max_connections_per_minute INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_max_connection_burst INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_max_concurrent INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_dns_queries_per_minute INTEGER NOT NULL DEFAULT 0;
ALTER TABLE engagement_policies ADD COLUMN l3_dns_burst INTEGER NOT NULL DEFAULT 0;
CREATE TABLE rtnet_audit_cursors (
  engagement_id TEXT PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE,
  last_seq INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS rtnet_audit_cursors;
ALTER TABLE engagement_policies DROP COLUMN l3_dns_burst;
ALTER TABLE engagement_policies DROP COLUMN l3_dns_queries_per_minute;
ALTER TABLE engagement_policies DROP COLUMN l3_max_concurrent;
ALTER TABLE engagement_policies DROP COLUMN l3_max_connection_burst;
ALTER TABLE engagement_policies DROP COLUMN l3_max_connections_per_minute;
ALTER TABLE engagement_policies DROP COLUMN l3_max_packet_burst;
ALTER TABLE engagement_policies DROP COLUMN l3_max_packets_per_second;
ALTER TABLE engagement_policies DROP COLUMN l3_gateway_enabled;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_dns_burst;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_dns_queries_per_minute;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_max_concurrent;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_connection_burst;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_connections_per_minute;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_packet_burst;
ALTER TABLE rate_limit_settings DROP COLUMN default_l3_packets_per_second;

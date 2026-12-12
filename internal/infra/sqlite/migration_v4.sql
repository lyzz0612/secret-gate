-- v4：持久化审计。用户身份按发生时保存快照，不与 users 建外键。
-- detail_json 只含注册方式、请求范围、密钥名、结果原因等元数据，不含密钥值、凭证或令牌。
CREATE TABLE audit_events (
  id            INTEGER PRIMARY KEY,
  created_at    TEXT NOT NULL,
  event_type    TEXT NOT NULL CHECK (event_type IN ('user.register', 'auth', 'secret.export')),
  result        TEXT NOT NULL CHECK (result IN ('success', 'failure')),
  user_id       INTEGER,
  provider_type TEXT NOT NULL DEFAULT '',
  external_id   TEXT NOT NULL DEFAULT '',
  display       TEXT NOT NULL DEFAULT '',
  source_ip     TEXT NOT NULL DEFAULT '',
  detail_json   TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_audit_events_created_at ON audit_events(created_at, id);
CREATE INDEX idx_audit_events_user_id ON audit_events(user_id, id);
CREATE INDEX idx_audit_events_type_result ON audit_events(event_type, result, id);

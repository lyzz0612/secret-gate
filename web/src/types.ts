export interface Group {
  id: number
  path: string
  name: string
  created_at: string
}

export interface SecretMeta {
  id: number
  group_id: number
  key: string
  updated_at: string
}

export interface Overview {
  groups: number
  secrets: number
  users: number
  providers: number
}

export interface Status {
  version: string
  schema: number
}

export interface PluginField {
  key: string
  label: string
  help?: string
  type: string
  options?: string[]
  required?: boolean
  secret?: boolean
  placeholder?: string
}

export interface ClaimField {
  key: string
  label: string
  example?: string
}

export interface PluginType {
  type: string
  label: string
  builtin: boolean
  config_fields: PluginField[]
  claim_fields: ClaimField[]
}

export interface Provider {
  id: number
  type: string
  name: string
  enabled: boolean
  config_json: string
  rules_json: string
  default_role: string // 'guest' | 'normal'
  auto_group_ids: number[]
  created_at: string
  updated_at: string
  type_label: string
}

export interface UserGroup {
  id: number
  name: string
  description: string
  created_at: string
  member_count: number
}

export interface Rule {
  field: string
  pattern: string
}

export interface UserRow {
  id: number
  provider_type: string
  external_id: string
  display: string
  kind: string
  role: string // 'guest' | 'normal'
  cred_kind: string // 'appkey' | 'password' | ''
  builtin: boolean
  source_id: number
  created_at: string
  last_seen_at: string
}

export interface Grant {
  id: number
  subject_kind: string
  subject_id: number
  target_kind: string
  target_id: number
  created_at: string
}

export interface Rejection {
  ts: string
  type: string
  ext_id: string
  display: string
  instance: string
  reason: string
  source_ip: string
}

export interface AuditDetail {
  method?: 'manual' | 'auto'
  instance?: string
  group?: string
  format?: string
  role?: string
  masked?: boolean
  keys?: string[]
  reason?: string
}

export interface AuditEvent {
  id: number
  created_at: string
  event_type: 'user.register' | 'auth' | 'secret.export'
  result: 'success' | 'failure'
  user_id?: number
  provider_type: string
  external_id: string
  display: string
  source_ip: string
  detail?: AuditDetail
}

export interface AuditQuery {
  user: string
  event_type: string
  result: string
  from: string
  to: string
}

export interface AuditResult {
  events: AuditEvent[]
  total: number
  page: number
  page_size: number
}

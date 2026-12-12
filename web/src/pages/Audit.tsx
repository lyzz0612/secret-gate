import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError } from '../api'
import type { AuditEvent, AuditQuery } from '../types'
import { Btn, Drawer, ErrorText, Field, TextInput, cn } from '../ui'

const PAGE_SIZE = 50

const EVENT_LABELS: Record<string, string> = {
  'user.register': '用户注册',
  auth: '认证',
  'secret.export': '密钥导出',
}

const EMPTY: AuditQuery = { user: '', event_type: '', result: '', from: '', to: '' }

export function AuditPage() {
  const [form, setForm] = useState<AuditQuery>(EMPTY)
  const [applied, setApplied] = useState<AuditQuery>(EMPTY)
  const [page, setPage] = useState(1)
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [total, setTotal] = useState(0)
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<AuditEvent | null>(null)
  const seq = useRef(0)

  const load = useCallback(async (q: AuditQuery, p: number) => {
    const ticket = ++seq.current
    setLoading(true)
    try {
      const out = await api.auditEvents({ ...q, page: p, limit: PAGE_SIZE })
      if (ticket !== seq.current) return // 已被更新的请求取代
      setEvents(out.events ?? [])
      setTotal(out.total ?? 0)
      setPage(out.page ?? p)
      setErr('')
    } catch (e) {
      if (ticket !== seq.current) return
      setErr(e instanceof ApiError ? e.message : '加载失败')
    } finally {
      if (ticket === seq.current) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load(EMPTY, 1)
    return () => {
      seq.current++
    }
  }, [load])

  const search = () => {
    setApplied(form)
    void load(form, 1)
  }

  const reset = () => {
    setForm(EMPTY)
    setApplied(EMPTY)
    void load(EMPTY, 1)
  }

  const goto = (p: number) => {
    if (p < 1) return
    void load(applied, p)
  }

  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))

  return (
    <div className="mx-auto max-w-[1100px] px-8 py-6">
      <div className="mb-4 flex items-baseline gap-2">
        <div className="mono-label">AUDIT</div>
        <div className="text-[12px] text-muted">
          谁在什么时候注册、谁取走了哪些密钥名；只记名称与元数据，不记密钥值、凭证与令牌
        </div>
      </div>

      <div className="border border-line bg-surface p-4">
        <div className="grid grid-cols-[minmax(160px,1fr)_150px_120px_180px_180px] gap-3">
          <Field label="用户">
            <TextInput
              mono
              value={form.user}
              placeholder="显示名 / 身份键"
              onChange={(e) => setForm({ ...form, user: e.target.value })}
              onKeyDown={(e) => e.key === 'Enter' && search()}
            />
          </Field>
          <Field label="事件">
            <Select
              value={form.event_type}
              onChange={(v) => setForm({ ...form, event_type: v })}
              options={[
                ['', '全部'],
                ['user.register', '用户注册'],
                ['auth', '认证'],
                ['secret.export', '密钥导出'],
              ]}
            />
          </Field>
          <Field label="结果">
            <Select
              value={form.result}
              onChange={(v) => setForm({ ...form, result: v })}
              options={[
                ['', '全部'],
                ['success', '成功'],
                ['failure', '失败'],
              ]}
            />
          </Field>
          <Field label="起始时间">
            <TextInput
              type="datetime-local"
              value={form.from}
              onChange={(e) => setForm({ ...form, from: e.target.value })}
            />
          </Field>
          <Field label="结束时间">
            <TextInput
              type="datetime-local"
              value={form.to}
              onChange={(e) => setForm({ ...form, to: e.target.value })}
            />
          </Field>
        </div>
        <div className="mt-3 flex items-center gap-2">
          <Btn variant="primary" onClick={search} disabled={loading}>
            {loading ? '查询中…' : '查询'}
          </Btn>
          <Btn onClick={reset} disabled={loading}>
            重置
          </Btn>
          <span className="ml-auto text-[11px] text-muted">保留 30 天且最多 10000 条，超限自动清理最旧记录</span>
        </div>
      </div>

      <ErrorText>{err}</ErrorText>

      <div className="mt-4 border border-line bg-surface">
        <div className="grid grid-cols-[170px_110px_70px_minmax(160px,1.4fr)_130px_minmax(200px,1.6fr)] gap-3 border-b border-line px-4 py-2">
          {['时间', '事件', '结果', '用户', '来源 IP', '摘要'].map((h) => (
            <div key={h} className="mono-label">
              {h}
            </div>
          ))}
        </div>

        {events.length === 0 && (
          <div className="px-4 py-10 text-center">
            <div className="mono-label">{loading ? 'LOADING' : 'EMPTY'}</div>
            <div className="mt-1 text-[12px] text-muted">
              {loading ? '正在读取审计记录' : '没有符合条件的审计记录'}
            </div>
          </div>
        )}

        {events.map((e, i) => (
          <button
            key={e.id}
            className="row-in grid w-full grid-cols-[170px_110px_70px_minmax(160px,1.4fr)_130px_minmax(200px,1.6fr)] items-center gap-3 border-b border-line/60 px-4 py-2 text-left last:border-0 hover:bg-surface2/40"
            style={{ animationDelay: `${Math.min(i, 20) * 25}ms` }}
            onClick={() => setDetail(e)}
          >
            <div className="font-mono text-[11.5px] text-muted">{formatTime(e.created_at)}</div>
            <div className="text-[12px] text-text">{EVENT_LABELS[e.event_type] ?? e.event_type}</div>
            <div
              className={cn(
                'mono-label',
                e.result === 'success' ? 'text-accent' : 'text-danger',
              )}
            >
              {e.result === 'success' ? '成功' : '失败'}
            </div>
            <div className="min-w-0">
              <div className="truncate font-mono text-[12px] text-text">{e.display || '匿名 / 未识别'}</div>
              <div className="truncate font-mono text-[10.5px] text-muted">
                {e.provider_type ? `${e.provider_type}${e.external_id ? ':' + e.external_id : ''}` : '—'}
              </div>
            </div>
            <div className="font-mono text-[11px] text-muted">{e.source_ip || '—'}</div>
            <div className="min-w-0 truncate text-[12px] text-muted">{summary(e)}</div>
          </button>
        ))}
      </div>

      <div className="mt-3 flex items-center gap-2">
        <span className="text-[12px] text-muted">
          共 <span className="font-mono text-text">{total}</span> 条 · 第{' '}
          <span className="font-mono text-text">{page}</span> / {pages} 页
        </span>
        <div className="ml-auto flex gap-2">
          <Btn disabled={loading || page <= 1} onClick={() => goto(page - 1)}>
            上一页
          </Btn>
          <Btn disabled={loading || page >= pages} onClick={() => goto(page + 1)}>
            下一页
          </Btn>
        </div>
      </div>

      {detail && (
        <Drawer open onOpenChange={(v) => !v && setDetail(null)} title={`AUDIT · #${detail.id}`} width={520}>
          <div className="space-y-5">
            <div className="grid grid-cols-[92px_1fr] gap-x-4 gap-y-1.5 border border-line bg-bg px-4 py-3 font-mono text-[12px]">
              <span className="text-muted">时间</span>
              <span>{detail.created_at}</span>
              <span className="text-muted">事件</span>
              <span>{EVENT_LABELS[detail.event_type] ?? detail.event_type}</span>
              <span className="text-muted">结果</span>
              <span className={detail.result === 'success' ? 'text-accent' : 'text-danger'}>
                {detail.result === 'success' ? '成功' : '失败'}
              </span>
              <span className="text-muted">用户</span>
              <span>{detail.display || '匿名 / 未识别'}</span>
              <span className="text-muted">身份键</span>
              <span>
                {detail.provider_type || '—'}
                {detail.external_id ? ':' + detail.external_id : ''}
              </span>
              <span className="text-muted">用户 ID</span>
              <span>{detail.user_id || '—'}</span>
              <span className="text-muted">来源 IP</span>
              <span>{detail.source_ip || '—'}</span>
            </div>

            <div>
              <div className="mono-label mb-2">元数据</div>
              <div className="space-y-1">
                {metaRows(detail).length === 0 && (
                  <div className="text-[12px] text-muted">无附加元数据</div>
                )}
                {metaRows(detail).map(([k, v]) => (
                  <div key={k} className="flex gap-3 border border-line bg-bg px-3 py-2 text-[12px]">
                    <span className="w-[72px] shrink-0 text-muted">{k}</span>
                    <span className="min-w-0 break-all font-mono">{v}</span>
                  </div>
                ))}
              </div>
            </div>

            {detail.detail?.keys && detail.detail.keys.length > 0 && (
              <div>
                <div className="mono-label mb-2">
                  实际返回密钥（{detail.detail.keys.length}）· 只有名称，无值
                </div>
                <div className="max-h-[280px] overflow-y-auto border border-line bg-bg">
                  {detail.detail.keys.map((k) => (
                    <div key={k} className="border-b border-line/60 px-3 py-1.5 font-mono text-[11.5px] last:border-0">
                      {k}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </Drawer>
      )}
    </div>
  )
}

function Select({
  value,
  onChange,
  options,
}: {
  value: string
  onChange: (v: string) => void
  options: [string, string][]
}) {
  return (
    <select
      className="h-9 w-full border border-line bg-bg px-2 text-[12.5px] text-text focus:border-accent/70 focus:outline-none"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    >
      {options.map(([v, label]) => (
        <option key={v} value={v}>
          {label}
        </option>
      ))}
    </select>
  )
}

function summary(e: AuditEvent) {
  const d = e.detail ?? {}
  if (e.result === 'failure') return d.reason || '—'
  switch (e.event_type) {
    case 'user.register':
      return [d.method === 'auto' ? '自动登记' : '后台创建', d.instance, d.role].filter(Boolean).join(' · ')
    case 'secret.export':
      return [
        d.group ? `group=${d.group}` : '全部授权',
        d.format ? `format=${d.format}` : '',
        d.masked ? 'guest 脱敏' : d.role ? `${d.role} 真值` : '',
        `${d.keys?.length ?? 0} 条`,
      ]
        .filter(Boolean)
        .join(' · ')
    default:
      return d.reason || d.instance || '—'
  }
}

function metaRows(e: AuditEvent): [string, string][] {
  const d = e.detail ?? {}
  const rows: [string, string][] = []
  if (d.method) rows.push(['方式', d.method === 'auto' ? 'auto（首次认证自动登记）' : 'manual（后台创建）'])
  if (d.instance) rows.push(['实例', d.instance])
  if (d.group) rows.push(['请求分组', d.group])
  if (d.format) rows.push(['格式', d.format])
  if (d.role) rows.push(['分级', d.role])
  if (d.masked !== undefined) rows.push(['脱敏', d.masked ? '是（guest 假值）' : '否（normal 真值）'])
  if (d.reason) rows.push(['原因', d.reason])
  return rows
}

// formatTime 把 RFC3339 转成本地时间的紧凑写法。
function formatTime(iso: string) {
  const t = new Date(iso)
  if (Number.isNaN(t.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${t.getFullYear()}-${pad(t.getMonth() + 1)}-${pad(t.getDate())} ${pad(t.getHours())}:${pad(t.getMinutes())}:${pad(t.getSeconds())}`
}

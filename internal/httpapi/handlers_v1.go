package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/lyzz0612/deploy-center/internal/app"
	"github.com/lyzz0612/deploy-center/internal/domain"
)

// ---------- 第一跳：换票 ----------

// handleV1Auth 凭证换短期 token。
// 认证链：插件 Parse（401）→ 内置型查用户行 / 实例型准入规则（403，不建用户）
// → 自动登记用户（按实例配置的分级与组）→ 按设置里的 TTL 签发 token。
// 三种凭证形态：X-App-Key 头（appkey） / Basic（账密） / Bearer（OIDC）。
// 路径里可带接入标识（实例名）：POST /v1/auth/{provider}——指名只用那一条实例。
func (s *server) handleV1Auth(w http.ResponseWriter, r *http.Request) {
	ip := requestSourceIP(r)
	if !s.limiter.allow(ip) {
		s.recordAudit(r.Context(), domain.AuditEvent{
			EventType: domain.AuditEventAuth, Result: domain.AuditResultFailure, SourceIP: ip,
			Detail: domain.AuditDetail{Instance: r.PathValue("provider"), Reason: "尝试过于频繁，请 1 分钟后再试"},
		})
		writeErr(w, http.StatusTooManyRequests, "尝试过于频繁，请 1 分钟后再试")
		return
	}

	outcome, err := s.deps.Identity.Authenticate(r.Context(), r, r.PathValue("provider"))
	if err != nil {
		// 常规凭证/准入失败由 IdentityService 记录，保留解析出的身份与实例信息。
		if errors.Is(err, app.ErrNoPlugin) {
			s.recordAudit(r.Context(), domain.AuditEvent{
				EventType: domain.AuditEventAuth, Result: domain.AuditResultFailure, SourceIP: ip,
				Detail: domain.AuditDetail{Instance: r.PathValue("provider"), Reason: "没有插件能处理该请求"},
			})
		}
		switch {
		case errors.Is(err, app.ErrUnknownProvider):
			writeErr(w, http.StatusUnauthorized, err.Error())
		case errors.Is(err, app.ErrNoPlugin), errors.Is(err, app.ErrTokenInvalid):
			writeErr(w, http.StatusUnauthorized, "凭证无效")
		case errors.Is(err, app.ErrNotAdmitted):
			writeErr(w, http.StatusForbidden, "凭证无效")
		default:
			mapErr(w, err)
		}
		return
	}

	u, created, err := s.deps.Identity.ResolveUser(r.Context(), outcome)
	if err != nil {
		if outcome.User == nil && outcome.Parsed != nil {
			s.recordAudit(r.Context(), domain.AuditEvent{
				EventType: domain.AuditEventUserRegister, Result: domain.AuditResultFailure,
				ProviderType: outcome.Parsed.Type, ExternalID: outcome.Parsed.ExtID, Display: outcome.Parsed.Disp,
				SourceIP: ip, Detail: domain.AuditDetail{Method: "auto", Instance: outcome.Instance.Name, Reason: err.Error()},
			})
		}
		mapErr(w, err)
		return
	}
	// 只在真正新建用户时记一条注册审计：之后每次换票只是认证，不重复登记。
	if created {
		s.recordAudit(r.Context(), domain.AuditEvent{
			EventType: domain.AuditEventUserRegister, Result: domain.AuditResultSuccess,
			UserID: u.ID, ProviderType: u.ProviderType, ExternalID: u.ExternalID, Display: u.Display, SourceIP: ip,
			Detail: domain.AuditDetail{Method: "auto", Instance: outcome.Instance.Name, Role: u.Role},
		})
	}

	ttl := s.deps.Settings.TokenTTL(r.Context())
	token, exp := s.deps.Tokens.Issue(u.ID, ttl, s.now())
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      token,
		"expires_in": int(ttl.Seconds()),
		"expires_at": exp.UTC().Format("2006-01-02T15:04:05Z"),
		"role":       u.Role,
		"display":    u.Display,
		"token_type": "Bearer",
	})
}

// ---------- 第二跳：导出 ----------

// handleExport CI 侧唯一取密钥入口：只认 /v1/auth 换发的短期 token。
// 认证：验 HMAC + exp（401）→ 按 uid 查用户行（用户已删 → 403）
// → 授权实时展开（无授权 = 空集 200）→ normal 解密 / guest 脱敏。
// ?group=path 只导该 path 及子孙；?format=env 输出 KEY=VALUE 行。
func (s *server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	auditFormat := format
	if auditFormat == "" {
		auditFormat = "json"
	}
	event := domain.AuditEvent{
		EventType: domain.AuditEventSecretExport, Result: domain.AuditResultFailure, SourceIP: requestSourceIP(r),
		Detail: domain.AuditDetail{Group: strings.TrimSpace(r.URL.Query().Get("group")), Format: auditFormat},
	}

	uid, err := s.deps.Tokens.Verify(bearerToken(r), s.now())
	if err != nil {
		event.Detail.Reason = "令牌无效或已过期"
		s.recordAudit(r.Context(), event)
		writeErr(w, http.StatusUnauthorized, event.Detail.Reason)
		return
	}
	event.UserID = uid

	u, err := s.deps.Users.Get(r.Context(), uid)
	if err != nil {
		// token 有效但用户行没了（被删）：票随人走，人没了票也没意义
		event.Detail.Reason = "用户不存在或已被删除"
		s.recordAudit(r.Context(), event)
		writeErr(w, http.StatusForbidden, event.Detail.Reason)
		return
	}
	event.ProviderType = u.ProviderType
	event.ExternalID = u.ExternalID
	event.Display = u.Display
	event.Detail.Role = u.Role

	entries, masked, err := s.deps.Export.Export(r.Context(), *u, event.Detail.Group)
	if err != nil {
		event.Detail.Reason = err.Error()
		s.recordAudit(r.Context(), event)
		mapErr(w, err)
		return
	}
	maskedCopy := masked
	event.Detail.Masked = &maskedCopy

	if format == "env" {
		// env 是扁平 namespace，装不下跨组同名 key：拒绝并点名冲突组
		// （与「含换行的值无法用 env 格式导出」同一先例——装不下就明说，不静默丢）
		owners := map[string][]string{}
		for _, e := range entries {
			owners[e.Key] = append(owners[e.Key], e.Group)
		}
		for k, gs := range owners {
			if len(gs) > 1 {
				sort.Strings(gs)
				event.Detail.Reason = "密钥 " + k + " 在多个分组出现（" + strings.Join(gs, ", ") + "），env 格式无法承载同名 key"
				s.recordAudit(r.Context(), event)
				writeErr(w, http.StatusUnprocessableEntity, event.Detail.Reason+"——用 ?group= 精确过滤")
				return
			}
		}
		var b strings.Builder
		if masked {
			// # 是 env 注释，source 无害；脚本可 grep 到被降级的信号
			b.WriteString("# guest: values are masked\n")
		}
		for _, e := range entries {
			// env 行格式无法承载换行：含换行的值直接拒绝，避免静默截断
			if strings.ContainsAny(e.Value, "\r\n") {
				event.Detail.Reason = "密钥 " + e.Key + " 含换行，无法用 env 格式导出"
				s.recordAudit(r.Context(), event)
				writeErr(w, http.StatusUnprocessableEntity, event.Detail.Reason)
				return
			}
			b.WriteString(e.Key)
			b.WriteByte('=')
			b.WriteString(e.Value)
			b.WriteByte('\n')
		}
		event.Result = domain.AuditResultSuccess
		event.Detail.Keys = auditKeys(entries)
		s.recordAudit(r.Context(), event)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(b.String()))
		return
	}

	event.Result = domain.AuditResultSuccess
	event.Detail.Keys = auditKeys(entries)
	s.recordAudit(r.Context(), event)
	writeJSON(w, http.StatusOK, map[string]any{"secrets": entries, "masked": masked})
}

// auditKeys 只记录"分组/密钥名"，值永远不进审计。
func auditKeys(entries []app.SecretEntry) []string {
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, entry.Group+"/"+entry.Key)
	}
	return keys
}

// bearerToken 提取 Authorization: Bearer <token>。
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	return ""
}

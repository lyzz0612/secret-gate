package httpapi

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lyzz0612/deploy-center/internal/app"
	"github.com/lyzz0612/deploy-center/internal/domain"
)

func requestSourceIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// recordAudit 审计不可用时不阻断业务；事件结构本身保证不会携带密钥值或凭证。
func (s *server) recordAudit(ctx context.Context, event domain.AuditEvent) {
	if err := s.deps.Audit.Record(ctx, event); err != nil {
		payload, _ := json.Marshal(event)
		log.Printf("audit: 持久化失败，降级服务日志 event=%s payload=%s err=%v", event.EventType, payload, err)
	}
}

func (s *server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := app.AuditFilter{
		User:      strings.TrimSpace(q.Get("user")),
		EventType: strings.TrimSpace(q.Get("event_type")),
		Result:    strings.TrimSpace(q.Get("result")),
		Limit:     50,
	}
	if filter.EventType != "" && filter.EventType != domain.AuditEventUserRegister &&
		filter.EventType != domain.AuditEventAuth && filter.EventType != domain.AuditEventSecretExport {
		writeErr(w, http.StatusBadRequest, "event_type 不合法")
		return
	}
	if filter.Result != "" && filter.Result != domain.AuditResultSuccess && filter.Result != domain.AuditResultFailure {
		writeErr(w, http.StatusBadRequest, "result 不合法")
		return
	}

	var err error
	if filter.From, err = parseAuditTime(q.Get("from")); err != nil {
		writeErr(w, http.StatusBadRequest, "from 必须是 RFC3339 时间")
		return
	}
	if filter.To, err = parseAuditTime(q.Get("to")); err != nil {
		writeErr(w, http.StatusBadRequest, "to 必须是 RFC3339 时间")
		return
	}

	page := int64(1)
	if raw := q.Get("page"); raw != "" {
		page, err = strconv.ParseInt(raw, 10, 31)
		if err != nil || page < 1 {
			writeErr(w, http.StatusBadRequest, "page 不合法")
			return
		}
	}
	if raw := q.Get("limit"); raw != "" {
		limit, parseErr := strconv.ParseInt(raw, 10, 31)
		if parseErr != nil || limit < 1 || limit > 200 {
			writeErr(w, http.StatusBadRequest, "limit 必须在 1 到 200 之间")
			return
		}
		filter.Limit = int(limit)
	}
	filter.Offset = int(page-1) * filter.Limit

	events, total, err := s.deps.Audit.List(r.Context(), filter)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events, "total": total, "page": page, "page_size": filter.Limit,
	})
}

func parseAuditTime(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "", err
	}
	return t.UTC().Format(time.RFC3339), nil
}

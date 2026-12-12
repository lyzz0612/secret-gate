package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/lyzz0612/deploy-center/internal/app"
	"github.com/lyzz0612/deploy-center/internal/domain"
)

type auditAPIResponse struct {
	Events   []domain.AuditEvent `json:"events"`
	Total    int                 `json:"total"`
	Page     int                 `json:"page"`
	PageSize int                 `json:"page_size"`
}

func getAudit(t *testing.T, env *exportEnv, query string) auditAPIResponse {
	t.Helper()
	code, body := env.api("GET", "/admin/api/audit"+query, nil)
	if code != 200 {
		t.Fatalf("查询审计失败 %d %s", code, body)
	}
	var out auditAPIResponse
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAuditAPI_RegisterAuthAndExport(t *testing.T) {
	env := newExportEnv(t)
	uid, appKey := env.createBuiltinUser("appkey", "audit-ci", "")

	// 重复注册形成一条失败事件。
	if code, _ := env.api("POST", "/admin/api/users", map[string]string{
		"type": "appkey", "external_id": "audit-ci",
	}); code != 409 {
		t.Fatalf("重复注册应 409, got %d", code)
	}

	code, body := env.api("POST", "/admin/api/groups", map[string]string{"path": "prod", "name": "生产"})
	if code != 201 {
		t.Fatalf("建组失败 %d %s", code, body)
	}
	var group struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &group); err != nil {
		t.Fatal(err)
	}
	const secretValue = "AUDIT-MUST-NOT-CONTAIN-THIS-VALUE"
	if code, _ := env.api("POST", fmt.Sprintf("/admin/api/groups/%d/secrets", group.ID),
		map[string]string{"key": "OSS_KEY", "value": secretValue}); code != 201 {
		t.Fatalf("建密钥失败 %d", code)
	}
	env.grant(uid, group.ID)
	env.setRole(uid, "normal")

	wrongKey := "ak_this-is-definitely-not-a-valid-key"
	if code, _ := env.authAppKey(wrongKey); code != 403 {
		t.Fatalf("错误 AppKey 应 403, got %d", code)
	}
	token := env.v1Token(env.authAppKey(appKey))
	if code, body := env.export(token, "?group=prod&format=env"); code != 200 || !strings.Contains(body, secretValue) {
		t.Fatalf("导出失败 %d %s", code, body)
	}
	if code, _ := env.export("invalid-token", "?group=prod"); code != 401 {
		t.Fatalf("无效导出令牌应 401, got %d", code)
	}

	registrations := getAudit(t, env, "?event_type=user.register&result=success&user=audit-ci")
	if registrations.Total != 1 || len(registrations.Events) != 1 {
		t.Fatalf("注册成功审计 = %+v", registrations)
	}
	registered := registrations.Events[0]
	if registered.UserID != uid || registered.Detail.Method != "manual" || registered.Detail.Role != "guest" {
		t.Errorf("注册审计字段 = %+v", registered)
	}

	failedRegistration := getAudit(t, env, "?event_type=user.register&result=failure&user=audit-ci")
	if failedRegistration.Total != 1 || failedRegistration.Events[0].Detail.Reason == "" {
		t.Errorf("注册失败审计 = %+v", failedRegistration)
	}
	authFailures := getAudit(t, env, "?event_type=auth&result=failure")
	if authFailures.Total != 1 || authFailures.Events[0].ProviderType != "appkey" || authFailures.Events[0].ExternalID != "" {
		t.Errorf("认证失败审计 = %+v", authFailures)
	}

	exports := getAudit(t, env, "?event_type=secret.export&result=success&user=audit-ci")
	if exports.Total != 1 {
		t.Fatalf("导出成功审计数 = %d", exports.Total)
	}
	exported := exports.Events[0]
	if exported.Detail.Group != "prod" || exported.Detail.Format != "env" || exported.Detail.Masked == nil || *exported.Detail.Masked {
		t.Errorf("导出请求元数据 = %+v", exported.Detail)
	}
	if len(exported.Detail.Keys) != 1 || exported.Detail.Keys[0] != "prod/OSS_KEY" {
		t.Errorf("实际返回密钥名 = %+v", exported.Detail.Keys)
	}
	failedExports := getAudit(t, env, "?event_type=secret.export&result=failure")
	if failedExports.Total != 1 || failedExports.Events[0].UserID != 0 || failedExports.Events[0].Detail.Reason == "" {
		t.Errorf("导出失败审计 = %+v", failedExports)
	}

	page := getAudit(t, env, "?limit=2&page=1")
	if page.Total < 5 || len(page.Events) != 2 || page.Page != 1 || page.PageSize != 2 {
		t.Errorf("分页响应 = %+v", page)
	}
	future := getAudit(t, env, "?from=2100-01-01T00%3A00%3A00Z")
	if future.Total != 0 || len(future.Events) != 0 {
		t.Errorf("时间筛选 = %+v", future)
	}
	if code, body := env.api("GET", "/admin/api/audit?event_type=nope", nil); code != 400 {
		t.Errorf("非法事件筛选应 400, got %d %s", code, body)
	}

	_, auditBody := env.api("GET", "/admin/api/audit", nil)
	for _, sensitive := range []string{secretValue, appKey, wrongKey, token} {
		if strings.Contains(auditBody, sensitive) {
			t.Errorf("审计响应包含敏感信息 %q", sensitive)
		}
	}
}

func TestAuditAPI_AutoRegistrationOnlyOnce(t *testing.T) {
	env := newExportEnv(t)
	env.createInstance("audit-auto", env.aud, nil)
	jwt := mintJWT(t, env.key, env.kid, defaultClaims(env.issuer, env.aud))
	env.v1Token(env.authJWT(jwt))
	env.v1Token(env.authJWT(jwt))

	out := getAudit(t, env, "?event_type=user.register&user=987654321")
	if out.Total != 1 || len(out.Events) != 1 {
		t.Fatalf("同一身份重复认证只应登记一次: %+v", out)
	}
	event := out.Events[0]
	if event.Result != domain.AuditResultSuccess || event.Detail.Method != "auto" || event.Detail.Instance != "audit-auto" {
		t.Errorf("自动注册审计 = %+v", event)
	}
}

func TestAuditAPI_RequiresAdminSession(t *testing.T) {
	env := newExportEnv(t)
	resp, err := http.Get(env.srv.URL + "/admin/api/audit")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("未登录查询审计应 401, got %d", resp.StatusCode)
	}
}

type failingAuditRepo struct{ app.Repo }

func (r failingAuditRepo) AppendAuditEvent(context.Context, domain.AuditEvent, string, int) error {
	return errors.New("audit unavailable")
}

func TestAuditAPI_ExportContinuesWhenAuditWriteFails(t *testing.T) {
	env := newExportEnvWithAuditRepo(t, func(repo app.Repo) app.Repo {
		return failingAuditRepo{Repo: repo}
	})
	env.createInstance("audit-fail-open", env.aud, nil)
	env.seed() // 首次空导出已验证一次审计写失败仍返回 200。

	token := env.jwtV1Token()
	code, body := env.export(token, "?group=minigames/prod")
	if code != 200 || !strings.Contains(body, "AKIA-EXPORT-TEST") {
		t.Errorf("审计写失败不应阻断导出, got %d %s", code, body)
	}
}

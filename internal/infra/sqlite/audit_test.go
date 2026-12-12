package sqlite

import (
	"context"
	"testing"

	"github.com/lyzz0612/deploy-center/internal/app"
	"github.com/lyzz0612/deploy-center/internal/domain"
)

func TestAuditEvents_FilterAndPagination(t *testing.T) {
	r := openRepo(t)
	ctx := context.Background()
	events := []domain.AuditEvent{
		{CreatedAt: "2026-12-01T00:00:00Z", EventType: domain.AuditEventUserRegister, Result: domain.AuditResultSuccess,
			UserID: 1, ProviderType: "appkey", ExternalID: "ci", Display: "CI", Detail: domain.AuditDetail{Method: "manual"}},
		{CreatedAt: "2026-12-02T00:00:00Z", EventType: domain.AuditEventSecretExport, Result: domain.AuditResultSuccess,
			UserID: 1, ProviderType: "appkey", ExternalID: "ci", Display: "CI", SourceIP: "127.0.0.1",
			Detail: domain.AuditDetail{Group: "prod", Format: "env", Keys: []string{"prod/OSS_KEY"}}},
		{CreatedAt: "2026-12-03T00:00:00Z", EventType: domain.AuditEventSecretExport, Result: domain.AuditResultFailure,
			UserID: 2, ProviderType: "github_oidc", ExternalID: "987", Display: "repo", Detail: domain.AuditDetail{Reason: "denied"}},
	}
	for _, event := range events {
		if err := r.AppendAuditEvent(ctx, event, "2026-11-01T00:00:00Z", 100); err != nil {
			t.Fatal(err)
		}
	}

	got, total, err := r.ListAuditEvents(ctx, app.AuditFilter{
		User: "ci", EventType: domain.AuditEventSecretExport, Result: domain.AuditResultSuccess,
		From: "2026-12-01T00:00:00Z", To: "2026-12-02T00:00:00Z", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("筛选结果 = %+v total=%d", got, total)
	}
	if got[0].Detail.Group != "prod" || len(got[0].Detail.Keys) != 1 || got[0].Detail.Keys[0] != "prod/OSS_KEY" {
		t.Errorf("审计详情未正确往返: %+v", got[0].Detail)
	}

	page1, total, err := r.ListAuditEvents(ctx, app.AuditFilter{Limit: 2})
	if err != nil || total != 3 || len(page1) != 2 || page1[0].ID != 3 || page1[1].ID != 2 {
		t.Fatalf("第一页 = %+v total=%d err=%v", page1, total, err)
	}
	page2, _, err := r.ListAuditEvents(ctx, app.AuditFilter{Limit: 2, Offset: 2})
	if err != nil || len(page2) != 1 || page2[0].ID != 1 {
		t.Fatalf("第二页 = %+v err=%v", page2, err)
	}
}

func TestAuditEvents_Retention(t *testing.T) {
	r := openRepo(t)
	ctx := context.Background()
	for _, ts := range []string{"2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", "2026-12-03T00:00:00Z"} {
		if err := r.AppendAuditEvent(ctx, domain.AuditEvent{
			CreatedAt: ts, EventType: domain.AuditEventAuth, Result: domain.AuditResultFailure,
		}, "2026-11-01T00:00:00Z", 2); err != nil {
			t.Fatal(err)
		}
	}
	// 过期事件即使在同一事务里新插入，也会立即清除。
	if err := r.AppendAuditEvent(ctx, domain.AuditEvent{
		CreatedAt: "2026-10-01T00:00:00Z", EventType: domain.AuditEventAuth, Result: domain.AuditResultFailure,
	}, "2026-11-01T00:00:00Z", 2); err != nil {
		t.Fatal(err)
	}

	got, total, err := r.ListAuditEvents(ctx, app.AuditFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(got) != 2 || got[0].CreatedAt != "2026-12-03T00:00:00Z" || got[1].CreatedAt != "2026-12-02T00:00:00Z" {
		t.Errorf("保留结果 = %+v total=%d", got, total)
	}
}

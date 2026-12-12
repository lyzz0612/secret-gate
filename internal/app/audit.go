package app

import (
	"context"
	"time"

	"github.com/lyzz0612/deploy-center/internal/domain"
)

// 审计保留策略：超期或超量即清理最旧记录，避免日志无限增长。
const (
	AuditRetention = 30 * 24 * time.Hour
	AuditMaxEvents = 10000
)

// AuditRecorder 供认证链写入持久化审计。
type AuditRecorder interface {
	Record(ctx context.Context, event domain.AuditEvent) error
}

type AuditService struct {
	repo Repo
	now  func() time.Time
}

func NewAuditService(repo Repo) *AuditService {
	return &AuditService{repo: repo, now: time.Now}
}

func (s *AuditService) Record(ctx context.Context, event domain.AuditEvent) error {
	if event.CreatedAt == "" {
		event.CreatedAt = s.now().UTC().Format(time.RFC3339)
	}
	return s.repo.AppendAuditEvent(ctx, event, s.expiredBefore(), AuditMaxEvents)
}

func (s *AuditService) Cleanup(ctx context.Context) error {
	return s.repo.CleanupAuditEvents(ctx, s.expiredBefore(), AuditMaxEvents)
}

func (s *AuditService) List(ctx context.Context, filter AuditFilter) ([]domain.AuditEvent, int64, error) {
	return s.repo.ListAuditEvents(ctx, filter)
}

func (s *AuditService) expiredBefore() string {
	return s.now().UTC().Add(-AuditRetention).Format(time.RFC3339)
}

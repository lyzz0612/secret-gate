package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lyzz0612/deploy-center/internal/app"
	"github.com/lyzz0612/deploy-center/internal/domain"
)

// AppendAuditEvent 写入一条审计，并在同一事务里执行保留策略（30 天 / 1 万条）。
func (r *Repo) AppendAuditEvent(ctx context.Context, event domain.AuditEvent, expiredBefore string, maxEvents int) error {
	detail, err := json.Marshal(event.Detail)
	if err != nil {
		return fmt.Errorf("encode audit detail: %w", err)
	}
	var userID any
	if event.UserID != 0 {
		userID = event.UserID
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(
		created_at, event_type, result, user_id, provider_type, external_id, display, source_ip, detail_json
	) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.CreatedAt, event.EventType, event.Result, userID, event.ProviderType,
		event.ExternalID, event.Display, event.SourceIP, string(detail)); err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	if err := cleanupAuditEvents(ctx, tx, expiredBefore, maxEvents); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Repo) CleanupAuditEvents(ctx context.Context, expiredBefore string, maxEvents int) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := cleanupAuditEvents(ctx, tx, expiredBefore, maxEvents); err != nil {
		return err
	}
	return tx.Commit()
}

func cleanupAuditEvents(ctx context.Context, ex execer, expiredBefore string, maxEvents int) error {
	if _, err := ex.ExecContext(ctx, `DELETE FROM audit_events WHERE created_at < ?`, expiredBefore); err != nil {
		return fmt.Errorf("cleanup expired audit events: %w", err)
	}
	if _, err := ex.ExecContext(ctx, `DELETE FROM audit_events WHERE id IN (
		SELECT id FROM audit_events ORDER BY id DESC LIMIT -1 OFFSET ?
	)`, maxEvents); err != nil {
		return fmt.Errorf("cleanup overflow audit events: %w", err)
	}
	return nil
}

func (r *Repo) ListAuditEvents(ctx context.Context, filter app.AuditFilter) ([]domain.AuditEvent, int64, error) {
	where := []string{}
	args := []any{}
	if filter.User != "" {
		pattern := "%" + filter.User + "%"
		where = append(where, `(display LIKE ? OR external_id LIKE ? OR provider_type LIKE ?)`)
		args = append(args, pattern, pattern, pattern)
	}
	if filter.EventType != "" {
		where = append(where, `event_type = ?`)
		args = append(args, filter.EventType)
	}
	if filter.Result != "" {
		where = append(where, `result = ?`)
		args = append(args, filter.Result)
	}
	if filter.From != "" {
		where = append(where, `created_at >= ?`)
		args = append(args, filter.From)
	}
	if filter.To != "" {
		where = append(where, `created_at <= ?`)
		args = append(args, filter.To)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}

	var total int64
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit events: %w", err)
	}

	query := `SELECT id, created_at, event_type, result, user_id, provider_type, external_id, display, source_ip, detail_json
		FROM audit_events` + whereSQL + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	queryArgs := append(append([]any{}, args...), filter.Limit, filter.Offset)
	rows, err := r.db.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()

	events := make([]domain.AuditEvent, 0)
	for rows.Next() {
		var event domain.AuditEvent
		var userID sql.NullInt64
		var detail string
		if err := rows.Scan(&event.ID, &event.CreatedAt, &event.EventType, &event.Result, &userID,
			&event.ProviderType, &event.ExternalID, &event.Display, &event.SourceIP, &detail); err != nil {
			return nil, 0, err
		}
		event.UserID = userID.Int64
		if err := json.Unmarshal([]byte(detail), &event.Detail); err != nil {
			return nil, 0, fmt.Errorf("decode audit event %d: %w", event.ID, err)
		}
		events = append(events, event)
	}
	return events, total, rows.Err()
}

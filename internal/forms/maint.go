package forms

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/audit"
	"github.com/tntrock/secure-exchange/internal/mail"
)

// RunMaintenance runs Maintain every `every` until ctx is done.
func (s *Service) RunMaintenance(ctx context.Context, log *audit.Log, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := s.Maintain(ctx, log); err != nil {
			slog.Error("forms maintenance", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Maintain drops drafts older than DraftTTL, applies the retention rule to responses, and sends daily digests.
func (s *Service) Maintain(ctx context.Context, log *audit.Log) error {
	if err := s.dropStaleDrafts(ctx); err != nil {
		return err
	}
	if err := s.sweepRetention(ctx, log); err != nil {
		return err
	}
	return s.sendDigests(ctx)
}

// dropResponses deletes the responses matching where (on form_responses r) with their unsaved attachments.
func (s *Service) dropResponses(ctx context.Context, where string, args ...any) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT r.id FROM form_responses r WHERE `+where+` FOR UPDATE`, args...)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	keys, err := dropAttachments(ctx, tx, `form_response_id = ANY($1)`, ids)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM form_responses WHERE id = ANY($1)`, ids); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	s.deleteBlobs(ctx, keys)
	return len(ids), nil
}

func (s *Service) dropStaleDrafts(ctx context.Context) error {
	_, err := s.dropResponses(ctx, `r.status = 'draft' AND r.created_at < $1`, s.now().Add(-DraftTTL))
	return err
}

// sweepRetention deletes the responses of forms that ended (closed or expired) more than RetentionDays ago.
func (s *Service) sweepRetention(ctx context.Context, log *audit.Log) error {
	rl, err := s.rules.Get(ctx)
	if err != nil || rl.RetentionDays <= 0 {
		return err
	}
	rows, err := s.pool.Query(ctx, `SELECT f.id FROM forms f WHERE least(coalesce(f.closed_at, f.expires_at), f.expires_at) < $1
		AND EXISTS (SELECT 1 FROM form_responses r WHERE r.form_id = f.id)`, s.now().AddDate(0, 0, -rl.RetentionDays))
	if err != nil {
		return err
	}
	forms, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	for _, id := range forms {
		n, err := s.dropResponses(ctx, `r.form_id = $1`, id)
		if err != nil {
			return err
		}
		if n > 0 {
			if err := log.Append(context.WithoutCancel(ctx), audit.Event{ActorType: "system", ActorID: "retention", Action: audit.ActFormRetention,
				TargetType: "form", TargetID: id.String(), Result: "ok", Detail: map[string]any{"responses": n, "retention_days": rl.RetentionDays}}); err != nil {
				slog.Error("forms retention: audit", "form", id, "err", err)
			}
		}
	}
	return nil
}

// sendDigests mails each daily-notify form's owner how many responses arrived since the last digest,
// at most once a day. The digest names the form and a count, never an answer.
func (s *Service) sendDigests(ctx context.Context) error {
	now := s.now()
	rows, err := s.pool.Query(ctx, `SELECT f.id, f.title, u.email,
		(SELECT count(*) FROM form_responses r WHERE r.form_id = f.id AND r.status = 'submitted'
		   AND r.submitted_at > coalesce(f.digest_sent_at, f.created_at))
		FROM forms f JOIN users u ON u.id = f.owner_id
		WHERE f.notify = 'daily' AND NOT u.disabled AND u.notify_upload
		  AND (f.digest_sent_at IS NULL OR f.digest_sent_at < $1)`, now.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	type due struct {
		id           uuid.UUID
		title, email string
		n            int
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.title, &d.email, &d.n); err != nil {
			rows.Close()
			return err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range list {
		if d.n == 0 {
			continue // nothing new: keep the window open so the next response is reported within a day
		}
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		subject, body := mail.NotifyFormDigest(d.title, d.n, s.baseURL+"/forms/"+d.id.String())
		err = s.outbox.Enqueue(ctx, tx, mail.Message{To: d.email, Subject: subject, Body: body})
		if err == nil {
			_, err = tx.Exec(ctx, `UPDATE forms SET digest_sent_at = $2 WHERE id = $1`, d.id, now)
		}
		if err == nil {
			err = tx.Commit(ctx)
		}
		tx.Rollback(ctx)
		if err != nil {
			return err
		}
	}
	return nil
}

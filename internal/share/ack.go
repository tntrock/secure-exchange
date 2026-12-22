package share

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// loadAck sets a.NeedsAck: the share asks for a confirmation and this recipient has not given one that
// covers every live file on it. Call it after loadFiles.
func (s *Service) loadAck(ctx context.Context, a *Access) error {
	if a.Share.AckText == "" {
		return nil
	}
	live, _ := liveFiles(a.Share)
	return s.pool.QueryRow(ctx, `SELECT NOT $2::uuid[] <@ COALESCE((SELECT array_agg(f) FROM share_acks k, unnest(k.file_ids) f WHERE k.recipient_id = $1), '{}')
		OR NOT EXISTS (SELECT 1 FROM share_acks WHERE recipient_id = $1)`, a.Recipient.ID, live).Scan(&a.NeedsAck)
}

func liveFiles(sh *Share) (ids []uuid.UUID, names []string) {
	ids, names = []uuid.UUID{}, []string{}
	for _, f := range sh.Files {
		if !f.Deleted {
			ids, names = append(ids, f.ID), append(names, f.Name)
		}
	}
	return ids, names
}

// Acknowledge records that the recipient agreed to the share's text for the files on it now. It reports whether
// that was needed; a repeated click adds nothing. ua must already be length-capped by the caller.
func (s *Service) Acknowledge(ctx context.Context, a *Access, ip, ua string) (bool, error) {
	if !a.NeedsAck {
		return false, nil
	}
	ids, names := liveFiles(a.Share)
	_, err := s.pool.Exec(ctx, `INSERT INTO share_acks (id, recipient_id, file_ids, file_names, ip, user_agent) VALUES ($1,$2,$3,$4,$5,$6)`,
		uuid.New(), a.Recipient.ID, ids, names, ip, ua)
	if err == nil {
		a.NeedsAck = false
	}
	return err == nil, err
}

// Ack is one row of the record: a confirmation, or a recipient without one (At nil).
type Ack struct {
	Email         string
	At            *time.Time
	IP, UserAgent string
	Files         []string
}

// Acks lists every confirmation on the share, and the recipients who have given none.
func (s *Service) Acks(ctx context.Context, shareID uuid.UUID) ([]Ack, error) {
	rows, err := s.pool.Query(ctx, `SELECT r.email, k.created_at, COALESCE(k.ip, ''), COALESCE(k.user_agent, ''), COALESCE(k.file_names, '{}')
		FROM share_recipients r LEFT JOIN share_acks k ON k.recipient_id = r.id WHERE r.share_id = $1 ORDER BY r.email, k.created_at`, shareID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Ack])
}

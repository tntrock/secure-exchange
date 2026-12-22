package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
)

// anchor remembers the newest row in a file outside the database. The chain alone cannot show that its last rows
// were deleted, or that the whole table was put back to an older state; a row the anchor names must still be there.
type anchor struct {
	ID   int64  `json:"id"`
	Hash []byte `json:"hash"`
}

// checkAnchor returns the anchored id if that row is gone or has another hash, else 0. Without a file there is
// nothing to compare with.
func (l *Log) checkAnchor(ctx context.Context) (lostID int64, err error) {
	if l.AnchorFile == "" {
		return 0, nil
	}
	b, err := os.ReadFile(l.AnchorFile)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var a anchor
	if err := json.Unmarshal(b, &a); err != nil || a.ID <= 0 {
		return 0, fmt.Errorf("audit anchor %s is not readable: %w", l.AnchorFile, err)
	}
	var hash []byte
	err = l.pool.QueryRow(ctx, `SELECT hash FROM audit_log WHERE id = $1`, a.ID).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !bytes.Equal(hash, a.Hash)) {
		return a.ID, nil
	}
	return 0, err
}

// StepAnchor checks the anchor and moves it to the newest row. A lost row is returned and leaves the anchor where
// it is, so the finding stays until an administrator removes the file.
func (l *Log) StepAnchor(ctx context.Context) (lostID int64, err error) {
	lostID, err = l.checkAnchor(ctx)
	if err != nil || lostID != 0 {
		return lostID, err
	}
	var a anchor
	err = l.pool.QueryRow(ctx, `SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&a.ID, &a.Hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return 0, err
	}
	tmp := l.AnchorFile + ".tmp" // renamed into place: a crash leaves the old anchor or the new one
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return 0, err
	}
	return 0, os.Rename(tmp, l.AnchorFile)
}

// RunAnchor steps every `every` until ctx is done and hands each finding to lost.
func (l *Log) RunAnchor(ctx context.Context, every time.Duration, lost func(ctx context.Context, id int64) error) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		id, err := l.StepAnchor(ctx)
		if err == nil && id != 0 {
			slog.Error("audit log: a known row is missing or was changed", "id", id)
			err = lost(ctx, id)
		}
		if err != nil && ctx.Err() == nil {
			slog.Error("audit anchor", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

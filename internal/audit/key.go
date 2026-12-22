package audit

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Row versions (audit_log.v).
const (
	vPlain = 1 // SHA-256(prev || row), written up to v1.1
	vMAC   = 2 // HMAC-SHA-256(key, prev || row)
)

const keyLen = 32

// macKey is the content of audit_key. It is a random key sealed under the master key, not derived from it, so
// old rows stay verifiable after a master key was rotated out.
type macKey struct {
	key  []byte
	from int64 // rows from this id on must be vMAC
}

func (k *macKey) chain(prev, canon []byte) []byte {
	h := hmac.New(sha256.New, k.key)
	h.Write(prev)
	h.Write(canon)
	return h.Sum(nil)
}

// Init makes sure the key exists. The app calls it before it lets the worker in, whose role may only read it.
func (l *Log) Init(ctx context.Context) error {
	_, err := l.loadKey(ctx)
	return err
}

// loadKey returns the key, creating it on the first use of a database. It is kept in memory, so a running
// process does not follow a swapped audit_key row.
func (l *Log) loadKey(ctx context.Context) (*macKey, error) {
	if k := l.key.Load(); k != nil {
		return k, nil
	}
	k, err := l.readKey(ctx, l.pool)
	if errors.Is(err, pgx.ErrNoRows) {
		k, err = l.createKey(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("audit key: %w", err)
	}
	l.key.Store(k)
	return k, nil
}

func aad(id uuid.UUID) []byte { return []byte("auditkey:" + id.String()) }

func (l *Log) readKey(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) (*macKey, error) {
	var id uuid.UUID
	var sealed []byte
	if err := q.QueryRow(ctx, `SELECT id, key_sealed FROM audit_key`).Scan(&id, &sealed); err != nil {
		return nil, err
	}
	b, err := l.keys.Open(sealed, aad(id))
	if err != nil {
		return nil, err
	}
	if len(b) != keyLen+8 {
		return nil, errors.New("bad length")
	}
	return &macKey{key: b[:keyLen], from: int64(binary.BigEndian.Uint64(b[keyLen:]))}, nil //nolint:gosec // G115: written from an int64 below
}

func (l *Log) createKey(ctx context.Context) (*macKey, error) {
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// the lock Append takes: no row can be added between reading max(id) and the commit
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return nil, err
	}
	if k, err := l.readKey(ctx, tx); !errors.Is(err, pgx.ErrNoRows) {
		return k, err // another process was first
	}
	k := &macKey{key: make([]byte, keyLen)}
	if _, err := rand.Read(k.key); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT COALESCE(max(id), 0) + 1 FROM audit_log`).Scan(&k.from); err != nil {
		return nil, err
	}
	id := uuid.New()
	sealed, err := l.keys.Seal(binary.BigEndian.AppendUint64(append([]byte{}, k.key...), uint64(k.from)), aad(id)) //nolint:gosec // G115: ids are positive
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_key (id, key_sealed) VALUES ($1, $2)`, id, sealed); err != nil {
		return nil, err
	}
	return k, tx.Commit(ctx)
}

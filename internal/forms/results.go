package forms

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Response is one submitted response. Answers is filled by GetResponse and Export only.
type Response struct {
	ID          uuid.UUID
	SubmittedAt time.Time
	Respondent  string // email; "" on a public form
	IP          string
	Attachments []Attachment
	Answers     Answers
}

// ownForm checks that id is one of owner's forms (any form when owner is nil) and returns it.
func (s *Service) ownForm(ctx context.Context, id uuid.UUID, owner *uuid.UUID) (*Form, error) {
	f, err := scanForm(s.pool.QueryRow(ctx, `SELECT `+formCols+` FROM forms f JOIN users u ON u.id = f.owner_id
		WHERE f.id = $1 AND ($2::uuid IS NULL OR f.owner_id = $2)`, id, owner))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return f, err
}

// Responses lists a form's submitted responses, newest first, with their attachments but without answers.
// owner nil means an admin.
func (s *Service) Responses(ctx context.Context, formID uuid.UUID, owner *uuid.UUID) ([]Response, error) {
	if _, err := s.ownForm(ctx, formID, owner); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT r.id, r.submitted_at, COALESCE(q.email, ''), r.ip FROM form_responses r
		LEFT JOIN form_respondents q ON q.id = r.respondent_id
		WHERE r.form_id = $1 AND r.status = 'submitted' ORDER BY r.submitted_at DESC, r.id`, formID)
	if err != nil {
		return nil, err
	}
	out := []Response{}
	idx := map[uuid.UUID]int{}
	for rows.Next() {
		var r Response
		if err := rows.Scan(&r.ID, &r.SubmittedAt, &r.Respondent, &r.IP); err != nil {
			rows.Close()
			return nil, err
		}
		r.Attachments = []Attachment{}
		idx[r.ID] = len(out)
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.pool.Query(ctx, `SELECT f.form_response_id, f.id, f.form_field, f.name, f.size, f.scan_status, f.form_saved, f.deleted_at IS NOT NULL
		FROM files f JOIN form_responses r ON r.id = f.form_response_id
		WHERE r.form_id = $1 AND r.status = 'submitted' AND f.deleted_at IS NULL ORDER BY f.created_at`, formID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rid uuid.UUID
		var x Attachment
		if err := rows.Scan(&rid, &x.ID, &x.Field, &x.Name, &x.Size, &x.ScanStatus, &x.Saved, &x.Deleted); err != nil {
			return nil, err
		}
		if i, ok := idx[rid]; ok {
			out[i].Attachments = append(out[i].Attachments, x)
		}
	}
	return out, rows.Err()
}

// open decrypts one response's answers.
func (s *Service) open(id uuid.UUID, sealed []byte) (Answers, error) {
	plain, err := s.keys.Open(sealed, []byte("form_answers:"+id.String()))
	if err != nil {
		return nil, err
	}
	var a Answers
	return a, json.Unmarshal(plain, &a)
}

// GetResponse returns one submitted response with its answers.
func (s *Service) GetResponse(ctx context.Context, formID, id uuid.UUID, owner *uuid.UUID) (*Form, *Response, error) {
	f, err := s.ownForm(ctx, formID, owner)
	if err != nil {
		return nil, nil, err
	}
	r := &Response{ID: id}
	var sealed []byte
	err = s.pool.QueryRow(ctx, `SELECT r.submitted_at, COALESCE(q.email, ''), r.ip, r.answers_sealed FROM form_responses r
		LEFT JOIN form_respondents q ON q.id = r.respondent_id
		WHERE r.id = $1 AND r.form_id = $2 AND r.status = 'submitted'`, id, formID).Scan(&r.SubmittedAt, &r.Respondent, &r.IP, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if r.Answers, err = s.open(id, sealed); err != nil {
		return nil, nil, err
	}
	if r.Attachments, err = s.attachments(ctx, `f.form_response_id = $1 AND f.deleted_at IS NULL`, id); err != nil {
		return nil, nil, err
	}
	return f, r, nil
}

// DeleteResponse removes one submitted response and its unsaved attachments. A listed respondent may then answer again.
func (s *Service) DeleteResponse(ctx context.Context, formID, id uuid.UUID, owner *uuid.UUID) error {
	if _, err := s.ownForm(ctx, formID, owner); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var rid *uuid.UUID
	err = tx.QueryRow(ctx, `SELECT respondent_id FROM form_responses WHERE id = $1 AND form_id = $2 AND status = 'submitted' FOR UPDATE`, id, formID).Scan(&rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	keys, err := dropAttachments(ctx, tx, `form_response_id = $1`, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM form_responses WHERE id = $1`, id); err != nil {
		return err
	}
	if rid != nil {
		if _, err := tx.Exec(ctx, `UPDATE form_respondents SET submitted_at = NULL WHERE id = $1`, *rid); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.deleteBlobs(ctx, keys)
	return nil
}

// SaveAttachment puts a clean attachment into the owner's own files, where it can be shared and outlives the response.
func (s *Service) SaveAttachment(ctx context.Context, formID, respID, fileID, owner uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `UPDATE files f SET form_saved = true FROM form_responses r, forms fo
		WHERE f.id = $1 AND f.form_response_id = r.id AND r.id = $2 AND r.form_id = fo.id AND fo.id = $3 AND fo.owner_id = $4
		  AND r.status = 'submitted' AND f.deleted_at IS NULL AND f.scan_status IN ('clean','skipped')`, fileID, respID, formID, owner)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// FieldSummary counts the answers of one field. Counts is per option for choice fields; Min/Max/Mean
// (decimal strings) for numbers; Answered for every field.
type FieldSummary struct {
	ID       string         `json:"id"`
	Answered int            `json:"answered"`
	Counts   map[string]int `json:"counts,omitempty"`
	Min      *string        `json:"min,omitempty"`
	Max      *string        `json:"max,omitempty"`
	Mean     *string        `json:"mean,omitempty"`
}

// Summary decrypts every submitted response and tallies it in Go (never with SQL over the answers).
func (s *Service) Summary(ctx context.Context, formID uuid.UUID, owner *uuid.UUID) (*Form, int, []FieldSummary, error) {
	f, err := s.ownForm(ctx, formID, owner)
	if err != nil {
		return nil, 0, nil, err
	}
	sums := make([]FieldSummary, len(f.Fields))
	mins, maxs := make([]*big.Rat, len(f.Fields)), make([]*big.Rat, len(f.Fields))
	totals := make([]*big.Rat, len(f.Fields))
	for i, fd := range f.Fields {
		sums[i].ID = fd.ID
		if fd.Type == TypeSingleChoice || fd.Type == TypeMultiChoice {
			sums[i].Counts = map[string]int{}
			for _, o := range fd.Options {
				sums[i].Counts[o] = 0
			}
		}
		totals[i] = new(big.Rat)
	}
	n := 0
	err = s.eachResponse(ctx, formID, func(_ *Response, a Answers) error {
		n++
		for i, fd := range f.Fields {
			ans, ok := a[fd.ID]
			if !ok {
				continue
			}
			sums[i].Answered++
			switch fd.Type {
			case TypeSingleChoice:
				sums[i].Counts[ans.Text]++
			case TypeMultiChoice:
				for _, c := range ans.Choices {
					sums[i].Counts[c]++
				}
			case TypeNumber:
				v, ok := parseNumber(ans.Text)
				if !ok {
					continue
				}
				if mins[i] == nil || v.Cmp(mins[i]) < 0 {
					mins[i] = v
				}
				if maxs[i] == nil || v.Cmp(maxs[i]) > 0 {
					maxs[i] = v
				}
				totals[i].Add(totals[i], v)
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, nil, err
	}
	for i, fd := range f.Fields {
		if fd.Type != TypeNumber || sums[i].Answered == 0 || mins[i] == nil {
			continue
		}
		lo, hi := ratString(mins[i]), ratString(maxs[i])
		mean := ratString(new(big.Rat).Quo(totals[i], big.NewRat(int64(sums[i].Answered), 1)))
		sums[i].Min, sums[i].Max, sums[i].Mean = &lo, &hi, &mean
	}
	return f, n, sums, nil
}

// ratString formats r with up to 4 decimals, trailing zeros removed.
func ratString(r *big.Rat) string {
	s := strings.TrimRight(r.FloatString(4), "0")
	return strings.TrimSuffix(s, ".")
}

// eachResponse decrypts submitted responses oldest first and calls fn for each.
func (s *Service) eachResponse(ctx context.Context, formID uuid.UUID, fn func(*Response, Answers) error) error {
	rows, err := s.pool.Query(ctx, `SELECT r.id, r.submitted_at, COALESCE(q.email, ''), r.answers_sealed FROM form_responses r
		LEFT JOIN form_respondents q ON q.id = r.respondent_id
		WHERE r.form_id = $1 AND r.status = 'submitted' ORDER BY r.submitted_at, r.id`, formID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		r := &Response{}
		var sealed []byte
		if err := rows.Scan(&r.ID, &r.SubmittedAt, &r.Respondent, &sealed); err != nil {
			return err
		}
		a, err := s.open(r.ID, sealed)
		if err != nil {
			return err
		}
		if err := fn(r, a); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Export writes the form's submitted responses as CSV (see WriteCSV) and returns the form.
func (s *Service) Export(ctx context.Context, formID uuid.UUID, owner *uuid.UUID, w io.Writer) (*Form, int, error) {
	f, err := s.ownForm(ctx, formID, owner)
	if err != nil {
		return nil, 0, err
	}
	names := map[string]string{}
	rows, err := s.pool.Query(ctx, `SELECT f.id, f.name FROM files f JOIN form_responses r ON r.id = f.form_response_id
		WHERE r.form_id = $1 AND r.status = 'submitted'`, formID)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, 0, err
		}
		names[id.String()] = name
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var out []ExportRow
	err = s.eachResponse(ctx, formID, func(r *Response, a Answers) error {
		out = append(out, ExportRow{ID: r.ID.String(), SubmittedAt: r.SubmittedAt, Respondent: r.Respondent, Answers: a, FileNames: names})
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return f, len(out), WriteCSV(w, f.Fields, out)
}

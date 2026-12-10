package forms

import (
	"encoding/csv"
	"io"
	"strings"
	"time"
)

// csvBOM makes Excel read the file as UTF-8.
const csvBOM = "\xef\xbb\xbf"

// formulaStart lists the first characters that make a spreadsheet treat a cell as a formula
// (ASCII and their full-width forms, which Excel and LibreOffice also accept), plus TAB and CR.
const formulaStart = "=+-@\t\r＝＋－＠"

// SafeCell defuses spreadsheet formula injection: a cell starting with a formula character gets a leading
// apostrophe, which spreadsheets show as text and do not evaluate.
func SafeCell(s string) string {
	if s != "" && strings.ContainsRune(formulaStart, []rune(s)[0]) {
		return "'" + s
	}
	return s
}

// ExportRow is one submitted response as the CSV writer needs it.
type ExportRow struct {
	ID          string
	SubmittedAt time.Time
	Respondent  string // email, or "" for a public form
	Answers     Answers
	FileNames   map[string]string // file id -> name, for file fields
}

// WriteCSV writes a BOM, a header row (labels) and one row per response. Every cell, headers included, goes
// through SafeCell; encoding/csv does the RFC 4180 quoting of commas, quotes and newlines.
func WriteCSV(w io.Writer, fields []Field, rows []ExportRow) error {
	if _, err := io.WriteString(w, csvBOM); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	head := []string{"response_id", "submitted_at", "respondent"}
	for _, f := range fields {
		head = append(head, f.Label)
	}
	if err := cw.Write(safeRow(head)); err != nil {
		return err
	}
	for _, r := range rows {
		rec := []string{r.ID, r.SubmittedAt.UTC().Format(time.RFC3339), r.Respondent}
		for _, f := range fields {
			a := r.Answers[f.ID]
			switch f.Type {
			case TypeMultiChoice:
				rec = append(rec, strings.Join(a.Choices, "; "))
			case TypeFile:
				names := make([]string, len(a.Files))
				for i, id := range a.Files {
					names[i] = r.FileNames[id]
				}
				rec = append(rec, strings.Join(names, "; "))
			default:
				rec = append(rec, a.Text)
			}
		}
		if err := cw.Write(safeRow(rec)); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func safeRow(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = SafeCell(s)
	}
	return out
}

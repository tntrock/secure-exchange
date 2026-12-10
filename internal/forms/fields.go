package forms

import (
	"crypto/rand"
	"encoding/json"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/tntrock/secure-exchange/internal/mail"
)

// Field types.
const (
	TypeShortText    = "short_text"
	TypeLongText     = "long_text"
	TypeSingleChoice = "single_choice"
	TypeMultiChoice  = "multi_choice"
	TypeNumber       = "number"
	TypeDate         = "date"
	TypeEmail        = "email"
	TypeFile         = "file"
)

// Limits on a form definition and its answers (spec §4, §6.1).
const (
	MaxFields        = 50
	MaxLabel         = 200
	MaxHelp          = 1000
	MaxOptions       = 50
	MaxOption        = 200
	MaxShortText     = 500
	MaxLongText      = 10000
	DefShortText     = 200
	DefLongText      = 2000
	MaxFilesPerField = 10
	MaxTitle         = 200
	MaxDescription   = 5000
	MaxNumberDigits  = 15
	MaxExts          = 50
)

// Field is one question. ID is assigned by the server; Options apply to choice fields only, Min/Max to numbers,
// MaxFiles/MaxBytes/Exts to file fields, MaxLen to text fields.
type Field struct {
	ID       string   `json:"id"`
	Type     string   `json:"type"`
	Label    string   `json:"label"`
	Help     string   `json:"help"`
	Required bool     `json:"required"`
	Options  []string `json:"options,omitempty"`
	MaxLen   int      `json:"max_len,omitempty"`
	Min      *string  `json:"min,omitempty"`
	Max      *string  `json:"max,omitempty"`
	MaxFiles int      `json:"max_files,omitempty"`
	MaxBytes int64    `json:"max_bytes,omitempty"`
	Exts     []string `json:"exts,omitempty"`
}

// ValidationError names the offending JSON field and a machine-readable code
// (required, too_many, too_long, invalid, out_of_range, unknown, locked, not_allowed).
// For answers, Field is "answers.<field id>".
type ValidationError struct{ Field, Code string }

func (e *ValidationError) Error() string { return "forms: " + e.Field + ": " + e.Code }

func invalid(field, code string) error { return &ValidationError{field, code} }

var (
	fieldIDRE = regexp.MustCompile(`^f_[a-z0-9]{8}$`)
	extRE     = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	numberRE  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	dateRE    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// newFieldID returns "f_" and 8 random base-36 characters.
func newFieldID() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err) // crypto/rand does not fail
		}
		b[i] = alphabet[n.Int64()]
	}
	return "f_" + string(b)
}

// bidi reports the Unicode bidirectional embedding, override and isolate controls (Trojan Source).
func bidi(r rune) bool {
	return r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 || r == 0x200E || r == 0x200F || r == 0x061C
}

// CleanText normalises a submitted or staff-entered string: valid UTF-8 required, NFC, CRLF and CR become LF.
// It refuses NUL, C0/C1 controls (except LF and TAB when multiline), and bidi controls; ok is false then.
// Single-line text is also trimmed.
func CleanText(s string, multiline bool) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for _, r := range s {
		if bidi(r) {
			return "", false
		}
		if unicode.IsControl(r) && (!multiline || (r != '\n' && r != '\t')) {
			return "", false
		}
	}
	s = norm.NFC.String(s)
	if !multiline {
		s = strings.TrimSpace(s)
	}
	return s, true
}

func runes(s string) int { return utf8.RuneCountInString(s) }

// cleanLabel cleans one definition string and checks its length.
func cleanLabel(field, s string, max int, multiline bool) (string, error) {
	s, ok := CleanText(s, multiline)
	if !ok {
		return "", invalid(field, "invalid")
	}
	if multiline {
		s = strings.TrimSpace(s)
	}
	if runes(s) > max {
		return "", invalid(field, "too_long")
	}
	return s, nil
}

// FileLimits is what the site allows for external uploads (rule 7) and the hard per-file cap.
type FileLimits struct {
	AllowFiles bool     // false: file fields are refused (public form under forms_public=no_files)
	Exts       []string // site list; empty = any
	MaxBytes   int64    // site per-file cap; 0 = unlimited
	HardMax    int64    // SX_MAX_FILE_SIZE
}

// NormalizeFields validates a definition from staff and returns it cleaned. prev maps the ids of the current
// definition: a field sent with a known id keeps it, any other gets a fresh one (staff never choose ids).
func NormalizeFields(in []Field, prev []Field, lim FileLimits) ([]Field, error) {
	if len(in) == 0 {
		return nil, invalid("fields", "required")
	}
	if len(in) > MaxFields {
		return nil, invalid("fields", "too_many")
	}
	known := map[string]bool{}
	for _, f := range prev {
		known[f.ID] = true
	}
	used := map[string]bool{}
	out := make([]Field, 0, len(in))
	for i, f := range in {
		p := "fields." + strconv.Itoa(i)
		g := Field{Type: f.Type, Required: f.Required}
		if f.ID != "" && known[f.ID] && !used[f.ID] {
			g.ID = f.ID
		} else {
			for g.ID == "" || used[g.ID] || known[g.ID] {
				g.ID = newFieldID()
			}
		}
		used[g.ID] = true
		var err error
		if g.Label, err = cleanLabel(p+".label", f.Label, MaxLabel, false); err != nil {
			return nil, err
		}
		if g.Label == "" {
			return nil, invalid(p+".label", "required")
		}
		if g.Help, err = cleanLabel(p+".help", f.Help, MaxHelp, true); err != nil {
			return nil, err
		}
		switch f.Type {
		case TypeShortText, TypeLongText:
			max, def := MaxShortText, DefShortText
			if f.Type == TypeLongText {
				max, def = MaxLongText, DefLongText
			}
			g.MaxLen = f.MaxLen
			if g.MaxLen == 0 {
				g.MaxLen = def
			}
			if g.MaxLen < 1 || g.MaxLen > max {
				return nil, invalid(p+".max_len", "out_of_range")
			}
		case TypeSingleChoice, TypeMultiChoice:
			if len(f.Options) < 1 {
				return nil, invalid(p+".options", "required")
			}
			if len(f.Options) > MaxOptions {
				return nil, invalid(p+".options", "too_many")
			}
			for _, o := range f.Options {
				o, err := cleanLabel(p+".options", o, MaxOption, false)
				if err != nil {
					return nil, err
				}
				if o == "" || slices.Contains(g.Options, o) {
					return nil, invalid(p+".options", "invalid")
				}
				g.Options = append(g.Options, o)
			}
		case TypeNumber:
			for _, b := range []struct {
				name string
				in   *string
				out  **string
			}{{"min", f.Min, &g.Min}, {"max", f.Max, &g.Max}} {
				if b.in == nil || *b.in == "" {
					continue
				}
				if _, ok := parseNumber(*b.in); !ok {
					return nil, invalid(p+"."+b.name, "invalid")
				}
				v := *b.in
				*b.out = &v
			}
			if g.Min != nil && g.Max != nil {
				lo, _ := parseNumber(*g.Min)
				hi, _ := parseNumber(*g.Max)
				if lo.Cmp(hi) > 0 {
					return nil, invalid(p+".max", "out_of_range")
				}
			}
		case TypeDate, TypeEmail:
		case TypeFile:
			if !lim.AllowFiles {
				return nil, invalid(p+".type", "not_allowed")
			}
			g.MaxFiles = f.MaxFiles
			if g.MaxFiles == 0 {
				g.MaxFiles = 1
			}
			if g.MaxFiles < 1 || g.MaxFiles > MaxFilesPerField {
				return nil, invalid(p+".max_files", "out_of_range")
			}
			g.MaxBytes = f.MaxBytes
			cap := lim.HardMax
			if lim.MaxBytes > 0 && (cap == 0 || lim.MaxBytes < cap) {
				cap = lim.MaxBytes
			}
			if g.MaxBytes == 0 {
				g.MaxBytes = cap
			}
			if g.MaxBytes < 1 || cap > 0 && g.MaxBytes > cap {
				return nil, invalid(p+".max_bytes", "out_of_range")
			}
			if len(f.Exts) > MaxExts {
				return nil, invalid(p+".exts", "too_many")
			}
			g.Exts = []string{}
			for _, e := range f.Exts {
				e = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(e)), ".")
				if !extRE.MatchString(e) {
					return nil, invalid(p+".exts", "invalid")
				}
				if len(lim.Exts) > 0 && !slices.Contains(lim.Exts, e) {
					return nil, invalid(p+".exts", "not_allowed")
				}
				if !slices.Contains(g.Exts, e) {
					g.Exts = append(g.Exts, e)
				}
			}
		default:
			return nil, invalid(p+".type", "invalid")
		}
		out = append(out, g)
	}
	return out, nil
}

// HasFileField reports whether any field takes attachments.
func HasFileField(fs []Field) bool {
	return slices.ContainsFunc(fs, func(f Field) bool { return f.Type == TypeFile })
}

// AllowedExts is what a file field accepts: its own list and the site's together (empty = any).
// none is true when both are set and share nothing.
func (f Field) AllowedExts(site []string) (exts []string, none bool) {
	switch {
	case len(f.Exts) == 0 && len(site) == 0:
		return []string{}, false
	case len(f.Exts) == 0:
		return slices.Sorted(slices.Values(site)), false
	case len(site) == 0:
		return slices.Sorted(slices.Values(f.Exts)), false
	}
	exts = []string{}
	for _, e := range f.Exts {
		if slices.Contains(site, e) {
			exts = append(exts, e)
		}
	}
	slices.Sort(exts)
	return exts, len(exts) == 0
}

// Answer is one stored answer: Text for text, number, date and email; Choices for choice fields; Files for
// file fields (file ids).
type Answer struct {
	Text    string   `json:"t,omitempty"`
	Choices []string `json:"c,omitempty"`
	Files   []string `json:"f,omitempty"`
}

// Answers maps field id to answer; unanswered optional fields are absent.
type Answers map[string]Answer

// ValidateAnswers checks raw answers from a respondent against the definition and returns them cleaned.
// raw maps field ids to a JSON string (text, number, date, email, single choice) or an array of strings
// (multi choice, and file ids for file fields). files reports, per file field, the attachment ids that
// are really on this draft for that field; an id not in it is refused. Unknown keys are refused.
func ValidateAnswers(fields []Field, raw map[string]json.RawMessage, files map[string][]string) (Answers, error) {
	byID := map[string]Field{}
	for _, f := range fields {
		byID[f.ID] = f
	}
	for k := range raw {
		if _, ok := byID[k]; !ok {
			return nil, invalid("answers", "unknown")
		}
	}
	out := Answers{}
	for _, f := range fields {
		p := "answers." + f.ID
		v, present := raw[f.ID]
		if present && string(v) == "null" {
			present = false
		}
		switch f.Type {
		case TypeMultiChoice, TypeFile:
			var list []string
			if present {
				if err := json.Unmarshal(v, &list); err != nil {
					return nil, invalid(p, "invalid")
				}
			}
			if len(list) == 0 {
				if f.Required {
					return nil, invalid(p, "required")
				}
				continue
			}
			seen := map[string]bool{}
			for _, s := range list {
				if seen[s] {
					return nil, invalid(p, "invalid")
				}
				seen[s] = true
				if f.Type == TypeMultiChoice && !slices.Contains(f.Options, s) {
					return nil, invalid(p, "invalid")
				}
				if f.Type == TypeFile && !slices.Contains(files[f.ID], s) {
					return nil, invalid(p, "invalid")
				}
			}
			if f.Type == TypeFile && len(list) > f.MaxFiles {
				return nil, invalid(p, "too_many")
			}
			if f.Type == TypeMultiChoice {
				// store in definition order so the CSV and summary are stable
				ordered := []string{}
				for _, o := range f.Options {
					if seen[o] {
						ordered = append(ordered, o)
					}
				}
				list = ordered
				out[f.ID] = Answer{Choices: list}
			} else {
				out[f.ID] = Answer{Files: list}
			}
			continue
		}
		var s string
		if present {
			if err := json.Unmarshal(v, &s); err != nil {
				return nil, invalid(p, "invalid")
			}
		}
		s, ok := CleanText(s, f.Type == TypeLongText)
		if !ok {
			return nil, invalid(p, "invalid")
		}
		if f.Type == TypeLongText {
			s = strings.TrimSpace(s)
		}
		if s == "" {
			if f.Required {
				return nil, invalid(p, "required")
			}
			continue
		}
		switch f.Type {
		case TypeShortText, TypeLongText:
			if runes(s) > f.MaxLen {
				return nil, invalid(p, "too_long")
			}
		case TypeSingleChoice:
			if !slices.Contains(f.Options, s) {
				return nil, invalid(p, "invalid")
			}
		case TypeNumber:
			n, ok := parseNumber(s)
			if !ok {
				return nil, invalid(p, "invalid")
			}
			if f.Min != nil {
				if lo, _ := parseNumber(*f.Min); n.Cmp(lo) < 0 {
					return nil, invalid(p, "out_of_range")
				}
			}
			if f.Max != nil {
				if hi, _ := parseNumber(*f.Max); n.Cmp(hi) > 0 {
					return nil, invalid(p, "out_of_range")
				}
			}
		case TypeDate:
			if !dateRE.MatchString(s) {
				return nil, invalid(p, "invalid")
			}
			if _, err := time.Parse(time.DateOnly, s); err != nil {
				return nil, invalid(p, "invalid")
			}
		case TypeEmail:
			a, ok := mail.ValidAddress(s)
			if !ok {
				return nil, invalid(p, "invalid")
			}
			s = a
		}
		out[f.ID] = Answer{Text: s}
	}
	return out, nil
}

// parseNumber accepts a plain decimal ("-12.50") of at most MaxNumberDigits significant digits.
func parseNumber(s string) (*big.Rat, bool) {
	if !numberRE.MatchString(s) {
		return nil, false
	}
	digits := strings.TrimLeft(strings.NewReplacer("-", "", ".", "").Replace(s), "0")
	if len(digits) > MaxNumberDigits {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(s)
	return r, ok
}

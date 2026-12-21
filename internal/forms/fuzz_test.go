package forms

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
)

// FuzzCleanText: accepted text has no control or bidi characters, and cleaning it again changes nothing.
func FuzzCleanText(f *testing.F) {
	for _, s := range []string{"hello", " a\r\nb\t", "e\u0301", "\u202eabc", "\x00", "\xff", "\u2028x"} {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, s string, multi bool) {
		out, ok := CleanText(s, multi)
		if !ok {
			return
		}
		for _, r := range out {
			if bidi(r) || unicode.IsControl(r) && (!multi || r != '\n' && r != '\t') {
				t.Fatalf("%q kept %U", out, r)
			}
		}
		if again, ok := CleanText(out, multi); !ok || again != out {
			t.Fatalf("not idempotent: %q -> %q (%v)", out, again, ok)
		}
	})
}

// FuzzFields sends a hostile definition through the validator. What it accepts must survive a save and reload
// unchanged, and must be able to judge any answers without a panic.
func FuzzFields(f *testing.F) {
	f.Add([]byte(`[{"type":"short_text","label":"Name","required":true,"max_len":5}]`), []byte(`"abc"`))
	f.Add([]byte(`[{"type":"number","label":"N","min":"-1.5","max":"10"}]`), []byte(`"3.25"`))
	f.Add([]byte(`[{"type":"multi_choice","label":"M","options":["a","b"]}]`), []byte(`["b","a"]`))
	f.Add([]byte(`[{"type":"single_choice","label":"S","options":["a"]},{"type":"date","label":"D"},{"type":"email","label":"E"}]`), []byte(`"2026-02-29"`))
	f.Add([]byte(`[{"type":"file","label":"F","exts":[".PDF"],"max_files":2}]`), []byte(`["x"]`))
	lim := FileLimits{AllowFiles: true, HardMax: 1 << 30}
	f.Fuzz(func(t *testing.T, def, answer []byte) {
		var in []Field
		if json.Unmarshal(def, &in) != nil {
			return
		}
		fs, err := NormalizeFields(in, nil, lim)
		if err != nil {
			return
		}
		again, err := NormalizeFields(fs, fs, lim)
		if err != nil {
			t.Fatalf("a saved definition is refused: %v\n%+v", err, fs)
		}
		if !reflect.DeepEqual(fs, again) {
			t.Fatalf("not stable:\n%+v\n%+v", fs, again)
		}
		if !json.Valid(answer) {
			return
		}
		raw := map[string]json.RawMessage{}
		for _, x := range fs {
			raw[x.ID] = answer
		}
		if ans, err := ValidateAnswers(fs, raw, nil); err == nil {
			for _, x := range fs {
				a, given := ans[x.ID]
				if x.Required && !given {
					t.Fatalf("required %s missing", x.Type)
				}
				if x.MaxLen > 0 && runes(a.Text) > x.MaxLen {
					t.Fatalf("answer longer than %d", x.MaxLen)
				}
			}
		}
	})
}

// FuzzWriteCSV: every export parses back to the same shape and no cell starts a formula.
func FuzzWriteCSV(f *testing.F) {
	f.Add("Label", "=1+1", "a;b")
	f.Add("＝x", "a\r\nb", `"q",`)
	f.Add("\t", "@SUM(A1)", "\xff")
	f.Fuzz(func(t *testing.T, label, text, choice string) {
		fields := []Field{{ID: "a", Type: TypeLongText, Label: label}, {ID: "b", Type: TypeMultiChoice, Label: "m"}}
		var b bytes.Buffer
		if err := WriteCSV(&b, fields, []ExportRow{{ID: "1", SubmittedAt: time.Unix(0, 0), Respondent: text,
			Answers: Answers{"a": {Text: text}, "b": {Choices: []string{choice, text}}}}}); err != nil {
			t.Fatal(err)
		}
		recs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(b.String(), csvBOM))).ReadAll()
		if err != nil || len(recs) != 2 || len(recs[1]) != 5 {
			t.Fatalf("%v %q", err, recs)
		}
		for _, rec := range recs {
			for _, c := range rec {
				if c != "" && strings.ContainsRune(formulaStart, []rune(c)[0]) {
					t.Fatalf("formula cell %q", c)
				}
			}
		}
	})
}

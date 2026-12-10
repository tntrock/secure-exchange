package forms

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func strp(s string) *string { return &s }

var allowFiles = FileLimits{AllowFiles: true, HardMax: 1 << 30}

func mustFields(t *testing.T, in []Field) []Field {
	t.Helper()
	out, err := NormalizeFields(in, nil, allowFiles)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wantCode(t *testing.T, err error, field, code string) {
	t.Helper()
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Code != code || (field != "" && ve.Field != field) {
		t.Fatalf("err = %v, want %s %s", err, field, code)
	}
}

func TestCleanText(t *testing.T) {
	for _, c := range []struct {
		in        string
		multiline bool
		want      string
		ok        bool
	}{
		{"  hi  ", false, "hi", true},
		{"a\r\nb\rc", true, "a\nb\nc", true},
		{"a\nb", false, "", false},             // newline in a single-line field
		{"tab\there", true, "tab\there", true}, // tab kept in long text
		{"tab\there", false, "", false},
		{"nul\x00", true, "", false},
		{"bell\x07", true, "", false},
		{"c1\u0085", true, "", false},
		{"rlo\u202eevil", false, "", false}, // Trojan Source override
		{"iso\u2067x", false, "", false},
		{"lrm\u200ex", false, "", false},
		{"bad\xffutf8", false, "", false},
		{"é", false, "é", true},                                                // NFC
		{"<script>alert(1)</script>", false, "<script>alert(1)</script>", true}, // kept verbatim: escaping is the renderer's job
		{"=cmd|' /C calc'!A0", false, "=cmd|' /C calc'!A0", true},
		{"中文問卷", false, "中文問卷", true},
	} {
		got, ok := CleanText(c.in, c.multiline)
		if ok != c.ok || got != c.want {
			t.Errorf("CleanText(%q, %v) = %q, %v; want %q, %v", c.in, c.multiline, got, ok, c.want, c.ok)
		}
	}
}

func TestNormalizeFieldsAssignsIDs(t *testing.T) {
	fs := mustFields(t, []Field{
		{ID: "f_attacker", Type: TypeShortText, Label: " Name "},
		{Type: TypeLongText, Label: "Notes", Help: "line1\r\nline2"},
		{Type: TypeSingleChoice, Label: "Pick", Options: []string{"A", " B "}},
	})
	seen := map[string]bool{}
	for _, f := range fs {
		if !fieldIDRE.MatchString(f.ID) || f.ID == "f_attacker" || seen[f.ID] {
			t.Fatalf("bad id %q", f.ID)
		}
		seen[f.ID] = true
	}
	if fs[0].Label != "Name" || fs[0].MaxLen != DefShortText || fs[1].MaxLen != DefLongText || fs[1].Help != "line1\nline2" {
		t.Fatalf("%+v", fs)
	}
	if strings.Join(fs[2].Options, ",") != "A,B" {
		t.Fatal(fs[2].Options)
	}
	// a known id is kept on update, an unknown one replaced
	again, err := NormalizeFields([]Field{{ID: fs[0].ID, Type: TypeShortText, Label: "Name"}, {ID: "f_zzzzzzzz", Type: TypeDate, Label: "D"}}, fs, allowFiles)
	if err != nil {
		t.Fatal(err)
	}
	if again[0].ID != fs[0].ID || again[1].ID == "f_zzzzzzzz" {
		t.Fatal(again)
	}
}

func TestNormalizeFieldsRejects(t *testing.T) {
	many := make([]Field, MaxFields+1)
	for i := range many {
		many[i] = Field{Type: TypeDate, Label: "x"}
	}
	opts := make([]string, MaxOptions+1)
	for i := range opts {
		opts[i] = strings.Repeat("o", i+1)
	}
	for _, c := range []struct {
		name  string
		in    []Field
		lim   FileLimits
		field string
		code  string
	}{
		{"empty", nil, allowFiles, "fields", "required"},
		{"too many", many, allowFiles, "fields", "too_many"},
		{"no label", []Field{{Type: TypeDate}}, allowFiles, "fields.0.label", "required"},
		{"long label", []Field{{Type: TypeDate, Label: strings.Repeat("x", MaxLabel+1)}}, allowFiles, "fields.0.label", "too_long"},
		{"bidi label", []Field{{Type: TypeDate, Label: "a\u202eb"}}, allowFiles, "fields.0.label", "invalid"},
		{"bad type", []Field{{Type: "html", Label: "x"}}, allowFiles, "fields.0.type", "invalid"},
		{"max_len", []Field{{Type: TypeShortText, Label: "x", MaxLen: MaxShortText + 1}}, allowFiles, "fields.0.max_len", "out_of_range"},
		{"no options", []Field{{Type: TypeSingleChoice, Label: "x"}}, allowFiles, "fields.0.options", "required"},
		{"dup options", []Field{{Type: TypeMultiChoice, Label: "x", Options: []string{"a", "a"}}}, allowFiles, "fields.0.options", "invalid"},
		{"too many options", []Field{{Type: TypeMultiChoice, Label: "x", Options: opts}}, allowFiles, "fields.0.options", "too_many"},
		{"bad min", []Field{{Type: TypeNumber, Label: "x", Min: strp("1e3")}}, allowFiles, "fields.0.min", "invalid"},
		{"min>max", []Field{{Type: TypeNumber, Label: "x", Min: strp("5"), Max: strp("1")}}, allowFiles, "fields.0.max", "out_of_range"},
		{"files off", []Field{{Type: TypeFile, Label: "x"}}, FileLimits{}, "fields.0.type", "not_allowed"},
		{"max_files", []Field{{Type: TypeFile, Label: "x", MaxFiles: MaxFilesPerField + 1}}, allowFiles, "fields.0.max_files", "out_of_range"},
		{"max_bytes", []Field{{Type: TypeFile, Label: "x", MaxBytes: 2 << 30}}, allowFiles, "fields.0.max_bytes", "out_of_range"},
		{"site cap", []Field{{Type: TypeFile, Label: "x", MaxBytes: 2000}}, FileLimits{AllowFiles: true, MaxBytes: 1000, HardMax: 1 << 30}, "fields.0.max_bytes", "out_of_range"},
		{"bad ext", []Field{{Type: TypeFile, Label: "x", Exts: []string{"p.df"}}}, allowFiles, "fields.0.exts", "invalid"},
		{"ext off site list", []Field{{Type: TypeFile, Label: "x", Exts: []string{"exe"}}}, FileLimits{AllowFiles: true, Exts: []string{"pdf"}, HardMax: 1 << 30}, "fields.0.exts", "not_allowed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := NormalizeFields(c.in, nil, c.lim)
			wantCode(t, err, c.field, c.code)
		})
	}
}

func TestFileFieldDefaults(t *testing.T) {
	fs, err := NormalizeFields([]Field{{Type: TypeFile, Label: "cv", Exts: []string{".PDF", "pdf", "docx"}}},
		nil, FileLimits{AllowFiles: true, MaxBytes: 5000, HardMax: 1 << 30, Exts: []string{"pdf", "docx", "txt"}})
	if err != nil {
		t.Fatal(err)
	}
	f := fs[0]
	if f.MaxFiles != 1 || f.MaxBytes != 5000 || strings.Join(f.Exts, ",") != "pdf,docx" {
		t.Fatalf("%+v", f)
	}
	exts, none := f.AllowedExts([]string{"pdf", "txt"})
	if none || strings.Join(exts, ",") != "pdf" {
		t.Fatal(exts, none)
	}
	if _, none := f.AllowedExts([]string{"txt"}); !none {
		t.Fatal("disjoint lists should allow nothing")
	}
	if exts, _ := (Field{}).AllowedExts([]string{"b", "a"}); strings.Join(exts, ",") != "a,b" {
		t.Fatal(exts)
	}
	if !HasFileField(fs) || HasFileField(nil) {
		t.Fatal("HasFileField")
	}
}

func raw(t *testing.T, m map[string]any) map[string]json.RawMessage {
	t.Helper()
	out := map[string]json.RawMessage{}
	for k, v := range m {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out[k] = b
	}
	return out
}

func surveyFields(t *testing.T) []Field {
	return mustFields(t, []Field{
		{Type: TypeShortText, Label: "Name", Required: true, MaxLen: 10},
		{Type: TypeLongText, Label: "Notes"},
		{Type: TypeSingleChoice, Label: "Size", Options: []string{"S", "M", "L"}},
		{Type: TypeMultiChoice, Label: "Tags", Options: []string{"x", "y", "z"}},
		{Type: TypeNumber, Label: "Age", Min: strp("0"), Max: strp("150")},
		{Type: TypeDate, Label: "When"},
		{Type: TypeEmail, Label: "Mail"},
		{Type: TypeFile, Label: "CV", MaxFiles: 2},
	})
}

func TestValidateAnswersOK(t *testing.T) {
	fs := surveyFields(t)
	id := func(i int) string { return fs[i].ID }
	a, err := ValidateAnswers(fs, raw(t, map[string]any{
		id(0): " Amy ", id(1): "<img src=x onerror=alert(1)>\r\nok", id(2): "M", id(3): []string{"z", "x"},
		id(4): "42.5", id(5): "2026-02-28", id(6): "A@Example.com", id(7): []string{"file-1"},
	}), map[string][]string{id(7): {"file-1", "file-2"}})
	if err != nil {
		t.Fatal(err)
	}
	if a[id(0)].Text != "Amy" || a[id(1)].Text != "<img src=x onerror=alert(1)>\nok" || a[id(2)].Text != "M" ||
		strings.Join(a[id(3)].Choices, ",") != "x,z" || a[id(4)].Text != "42.5" || a[id(6)].Text != "a@example.com" ||
		strings.Join(a[id(7)].Files, ",") != "file-1" {
		t.Fatalf("%+v", a)
	}
	// optional fields may be absent or null
	a, err = ValidateAnswers(fs, raw(t, map[string]any{id(0): "Bo", id(2): nil}), nil)
	if err != nil || len(a) != 1 {
		t.Fatal(a, err)
	}
}

func TestValidateAnswersRejects(t *testing.T) {
	fs := surveyFields(t)
	id := func(i int) string { return fs[i].ID }
	files := map[string][]string{id(7): {"f1", "f2", "f3"}}
	base := func(extra map[string]any) map[string]any {
		m := map[string]any{id(0): "ok"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, c := range []struct {
		name  string
		in    map[string]any
		field string
		code  string
	}{
		{"unknown key", base(map[string]any{"f_injected": "x"}), "answers", "unknown"},
		{"sql-ish key", base(map[string]any{"'; DROP TABLE forms;--": "x"}), "answers", "unknown"},
		{"required missing", map[string]any{}, "answers." + id(0), "required"},
		{"required blank", map[string]any{id(0): "   "}, "answers." + id(0), "required"},
		{"too long", map[string]any{id(0): strings.Repeat("字", 11)}, "answers." + id(0), "too_long"},
		{"newline in short", map[string]any{id(0): "a\nb"}, "answers." + id(0), "invalid"},
		{"wrong type", map[string]any{id(0): 5}, "answers." + id(0), "invalid"},
		{"object", map[string]any{id(0): map[string]string{"$gt": ""}}, "answers." + id(0), "invalid"},
		{"bidi", map[string]any{id(0): "a\u202eb"}, "answers." + id(0), "invalid"},
		{"nul", base(map[string]any{id(1): "x\x00"}), "answers." + id(1), "invalid"},
		{"choice off list", base(map[string]any{id(2): "XL"}), "answers." + id(2), "invalid"},
		{"choice as array", base(map[string]any{id(2): []string{"S"}}), "answers." + id(2), "invalid"},
		{"multi off list", base(map[string]any{id(3): []string{"x", "<b>"}}), "answers." + id(3), "invalid"},
		{"multi dup", base(map[string]any{id(3): []string{"x", "x"}}), "answers." + id(3), "invalid"},
		{"multi as string", base(map[string]any{id(3): "x"}), "answers." + id(3), "invalid"},
		{"number syntax", base(map[string]any{id(4): "1e9"}), "answers." + id(4), "invalid"},
		{"number formula", base(map[string]any{id(4): "=1+1"}), "answers." + id(4), "invalid"},
		{"number range", base(map[string]any{id(4): "151"}), "answers." + id(4), "out_of_range"},
		{"number digits", base(map[string]any{id(4): "0.1234567890123456"}), "answers." + id(4), "invalid"},
		{"date format", base(map[string]any{id(5): "2026/01/01"}), "answers." + id(5), "invalid"},
		{"date value", base(map[string]any{id(5): "2026-02-30"}), "answers." + id(5), "invalid"},
		{"email", base(map[string]any{id(6): "Evil <a@b.c>"}), "answers." + id(6), "invalid"},
		{"email header", base(map[string]any{id(6): "a@b.c\r\nBcc: x@y.z"}), "answers." + id(6), "invalid"},
		{"file not on draft", base(map[string]any{id(7): []string{"other"}}), "answers." + id(7), "invalid"},
		{"too many files", base(map[string]any{id(7): []string{"f1", "f2", "f3"}}), "answers." + id(7), "too_many"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := ValidateAnswers(fs, raw(t, c.in), files)
			wantCode(t, err, c.field, c.code)
		})
	}
}

func TestRequiredChoiceAndFile(t *testing.T) {
	fs := mustFields(t, []Field{{Type: TypeMultiChoice, Label: "m", Options: []string{"a"}, Required: true}, {Type: TypeFile, Label: "f", Required: true}})
	_, err := ValidateAnswers(fs, raw(t, map[string]any{fs[0].ID: []string{}}), nil)
	wantCode(t, err, "answers."+fs[0].ID, "required")
	_, err = ValidateAnswers(fs, raw(t, map[string]any{fs[0].ID: []string{"a"}}), nil)
	wantCode(t, err, "answers."+fs[1].ID, "required")
}

func TestSafeCell(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"plain":        "plain",
		"=SUM(A1)":     "'=SUM(A1)",
		"+1":           "'+1",
		"-1":           "'-1",
		"@cmd":         "'@cmd",
		"\tx":          "'\tx",
		"\rx":          "'\rx",
		"＝HYPERLINK()": "'＝HYPERLINK()",
		"＋x":           "'＋x",
		"－x":           "'－x",
		"＠x":           "'＠x",
		"a=b":          "a=b",
	} {
		if got := SafeCell(in); got != want {
			t.Errorf("SafeCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteCSV(t *testing.T) {
	fs := mustFields(t, []Field{
		{Type: TypeShortText, Label: "=Name"},
		{Type: TypeLongText, Label: "Notes"},
		{Type: TypeMultiChoice, Label: "Tags", Options: []string{"-a", "b"}},
		{Type: TypeFile, Label: "CV"},
	})
	at := time.Date(2026, 12, 10, 1, 2, 3, 0, time.UTC)
	rows := []ExportRow{{ID: "r1", SubmittedAt: at, Respondent: "a@b.c", Answers: Answers{
		fs[0].ID: {Text: "=HYPERLINK(\"http://evil\",\"click\")"},
		fs[1].ID: {Text: "line1\nline2, \"quoted\""},
		fs[2].ID: {Choices: []string{"-a", "b"}},
		fs[3].ID: {Files: []string{"id1"}},
	}, FileNames: map[string]string{"id1": "@evil.pdf"}}}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, fs, rows); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if !bytes.HasPrefix(b, []byte(csvBOM)) {
		t.Fatal("no BOM")
	}
	recs, err := csv.NewReader(bytes.NewReader(b[len(csvBOM):])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"response_id", "submitted_at", "respondent", "'=Name", "Notes", "Tags", "CV"},
		{"r1", "2026-12-10T01:02:03Z", "a@b.c", "'=HYPERLINK(\"http://evil\",\"click\")", "line1\nline2, \"quoted\"", "'-a; b", "'@evil.pdf"},
	}
	if len(recs) != 2 {
		t.Fatal(recs)
	}
	for i := range want {
		if strings.Join(recs[i], "|") != strings.Join(want[i], "|") {
			t.Errorf("row %d = %q, want %q", i, recs[i], want[i])
		}
	}
}

func TestParseNumberAndRat(t *testing.T) {
	for _, s := range []string{"0", "-0", "10", "-12.50", "0.000000000000001"} {
		if _, ok := parseNumber(s); !ok {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"", "01", "1.", ".5", "+1", "1e2", "0x10", "1,000", "NaN", "1234567890123456"} {
		if _, ok := parseNumber(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
	for in, want := range map[string]string{"10": "10", "2.5": "2.5", "1.23456": "1.2346", "0": "0", "-3": "-3"} {
		r, _ := parseNumber(in)
		if got := ratString(r); got != want {
			t.Errorf("ratString(%s) = %s, want %s", in, got, want)
		}
	}
}

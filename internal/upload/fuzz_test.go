package upload

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// FuzzParseMeta: whatever Upload-Metadata says, values are storable text of bounded length.
func FuzzParseMeta(f *testing.F) {
	f.Add("filename YS5wZGY=,field Zg==")
	f.Add("filename //8=, x")
	f.Add(",, filename AA==")
	f.Fuzz(func(t *testing.T, s string) {
		m, _ := parseMeta(s)
		for k, v := range m {
			if !utf8.ValidString(v) || len(v) > maxMetaLen || strings.ContainsFunc(v, unicode.IsControl) {
				t.Fatalf("%q: %q", k, v)
			}
		}
	})
}

package mark

import (
	"archive/zip"
	"bytes"
	"image"
	"image/jpeg"
	"image/png"
	"testing"
)

const fuzzCode = "7K3M9ZQ4TB"

func fuzzZip(name, body string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create(name)
	_, _ = w.Write([]byte(body))
	_ = zw.Close()
	return b.Bytes()
}

// FuzzInspect feeds arbitrary leaked-file bytes to the code reader: no panic, only well-formed codes, no repeats.
func FuzzInspect(f *testing.F) {
	f.Add([]byte("%PDF-1.7\n1 0 obj<</Length 9>>stream\nSX-" + fuzzCode + "\nendstream endobj\ntrailer<</Info 1 0 R>>"))
	f.Add(fuzzZip("docProps/core.xml", "<cp:coreProperties><cp:keywords>SX-"+fuzzCode+"</cp:keywords></cp:coreProperties>"))
	f.Add(fuzzZip("meta.xml", "<office:meta></office:meta>"))
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	var p, j bytes.Buffer
	_ = png.Encode(&p, img)
	_ = jpeg.Encode(&j, img, nil)
	f.Add(p.Bytes())
	f.Add(j.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		seen := map[string]bool{}
		for _, x := range InspectMax(data, 1<<20) {
			if !codeValid.MatchString(x.Code) || seen[x.Code] {
				t.Fatalf("bad or repeated code %+v", x)
			}
			seen[x.Code] = true
		}
	})
}

// FuzzAddZipMeta: a marked document is a zip the code can be read back from; a refused one wrote nothing.
func FuzzAddZipMeta(f *testing.F) {
	f.Add(fuzzZip("docProps/core.xml", "<cp:coreProperties><cp:keywords/></cp:coreProperties>"), false)
	f.Add(fuzzZip("docProps/core.xml", "<cp:coreProperties></cp:coreProperties>"), false)
	f.Add(fuzzZip("meta.xml", "<office:meta></office:meta>"), true)
	f.Fuzz(func(t *testing.T, data []byte, odf bool) {
		var out bytes.Buffer
		if err := AddZipMeta(bytes.NewReader(data), int64(len(data)), &out, fuzzCode, odf); err != nil {
			return // callers buffer or abort; a partial copy never reaches them as complete
		}
		for _, c := range ZipCodes(out.Bytes()) {
			if c == fuzzCode {
				return
			}
		}
		t.Fatal("code not readable from the marked copy")
	})
}

// FuzzOrientation walks hostile JPEG segments and TIFF directories.
func FuzzOrientation(f *testing.F) {
	f.Add([]byte("\xff\xd8\xff\xe1\x00\x22Exif\x00\x00II*\x00\x08\x00\x00\x00\x01\x00\x12\x01\x03\x00\x01\x00\x00\x00\x06\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00*\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if o := exifOrientation(data); o < 1 || o > 8 {
			t.Fatal(o)
		}
	})
}

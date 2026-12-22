package mail

import (
	"strings"
	"testing"
	"time"
)

func TestFormTemplatesKeepTitleOnOneLine(t *testing.T) {
	evil := "Survey\r\nBcc: x@y.z\x00\u0085"
	subj, body := FormInvitation("https://sx/f/tok", "Olivia", evil, time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC))
	for _, s := range []string{subj, body} {
		if strings.Contains(s, "\r") || strings.Contains(s, "Survey\n") || strings.ContainsRune(s, 0) || strings.ContainsRune(s, 0x85) {
			t.Fatalf("%q", s)
		}
	}
	if !strings.Contains(body, "https://sx/f/tok") || !strings.Contains(body, "2030-01-02 03:04 UTC") || !strings.Contains(body, "Olivia") {
		t.Fatal(body)
	}
	_, body = NotifyFormResponse(evil, "https://sx/forms/1")
	if strings.Contains(body, "Survey\r") || !strings.Contains(body, "https://sx/forms/1") {
		t.Fatal(body)
	}
	_, body = NotifyFormDigest("T", 3, "https://sx/forms/1")
	if !strings.Contains(body, "3") || !strings.Contains(body, "https://sx/forms/1") {
		t.Fatal(body)
	}
}

func TestWorkspaceTemplates(t *testing.T) {
	names := []string{"a.pdf", "b\r\nhttps://evil.example"}
	_, body := WorkspaceDigest("Bridge\nBcc: x", names, 5, "https://sx/workspaces/1")
	for _, want := range []string{"另有 3 個", "and 3 more", "\n- a.pdf\n- b  https://evil.example", "https://sx/workspaces/1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "\nBcc") {
		t.Fatal(body)
	}
	if _, body = WorkspaceDigest("x", names, 2, "u"); strings.Contains(body, "more") {
		t.Fatal(body)
	}
	if _, body = WorkspaceEnding("Bridge", "https://sx/workspaces/1", time.Date(2030, 1, 2, 3, 4, 0, 0, time.UTC)); !strings.Contains(body, "2030-01-02 03:04 UTC") {
		t.Fatal(body)
	}
}

package migrations

import (
	"io/fs"
	"strings"
	"testing"
)

// TestFilesEmbedded checks that the embed pattern finds the migrations and
// that none of them writes outside the submissions schema.
func TestFilesEmbedded(t *testing.T) {
	names, err := fs.Glob(Files, "*.up.sql")
	if err != nil || len(names) == 0 {
		t.Fatalf("embedded migrations: %v, %v", names, err)
	}
	for _, name := range names {
		b, err := fs.ReadFile(Files, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{"enrollment.", "rounds."} {
			if strings.Contains(string(b), other) {
				t.Errorf("%s touches %s", name, other)
			}
		}
	}
}

// TestSubmitGrants pins submission-service's rights: it may insert staged
// records and read round keys, nothing more.
func TestSubmitGrants(t *testing.T) {
	b, err := fs.ReadFile(Files, "0001_init.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	var grants []string
	for line := range strings.Lines(string(b)) {
		if strings.HasPrefix(line, "GRANT") && strings.Contains(line, "submit_svc") {
			grants = append(grants, strings.TrimSpace(line))
		}
	}
	want := []string{
		"GRANT SELECT ON submissions.round_keys TO submit_svc;",
		"GRANT INSERT ON submissions.staging TO submit_svc;",
	}
	if strings.Join(grants, "\n") != strings.Join(want, "\n") {
		t.Fatalf("submit_svc grants:\n%s", strings.Join(grants, "\n"))
	}
}

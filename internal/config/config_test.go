package config

import "testing"

// envOf returns a getenv function backed by m.
func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// required holds the settings that have no default.
func required() map[string]string {
	return map[string]string{"DB_USER": "tally_svc", "DB_PASSWORD_FILE": "/run/secrets/db_password"} //nolint:gosec // a file path, not a password
}

func TestLoadDefaults(t *testing.T) {
	c, err := load(envOf(required()))
	if err != nil {
		t.Fatal(err)
	}
	if c.DB.Host != "postgres" || c.DB.Name != "apocm" || c.DB.User != "tally_svc" || c.KMFile != "/run/secrets/k_m" {
		t.Fatalf("config = %+v", c)
	}
	// D16: t = 3, RETENTION_DAYS = 90.
	if c.Threshold != 3 || c.RetentionDays != 90 {
		t.Fatalf("t = %d, retention = %d days", c.Threshold, c.RetentionDays)
	}
}

func TestLoadOverrides(t *testing.T) {
	m := required()
	for k, v := range map[string]string{"DB_HOST": "db", "DB_NAME": "x", "K_M_FILE": "/k", "RETENTION_DAYS": "30", "T": "5"} {
		m[k] = v
	}
	c, err := load(envOf(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.DB.Host != "db" || c.DB.Name != "x" || c.KMFile != "/k" || c.RetentionDays != 30 || c.Threshold != 5 {
		t.Fatalf("config = %+v", c)
	}
}

func TestLoadRequires(t *testing.T) {
	if _, err := load(envOf(map[string]string{"DB_PASSWORD_FILE": "/p"})); err == nil {
		t.Error("missing DB_USER accepted")
	}
	if _, err := load(envOf(map[string]string{"DB_USER": "u"})); err == nil {
		t.Error("missing DB_PASSWORD_FILE accepted")
	}
}

func TestLoadRejectsBadNumbers(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"RETENTION_DAYS", "0"}, {"RETENTION_DAYS", "-1"}, {"RETENTION_DAYS", "90d"},
		{"T", "0"}, {"T", "three"}, {"T", "2.5"},
	} {
		m := required()
		m[tc.key] = tc.value
		if _, err := load(envOf(m)); err == nil {
			t.Errorf("%s=%q accepted", tc.key, tc.value)
		}
	}
}

// TestLoadBounds checks the floor of T and the ceiling of RETENTION_DAYS,
// and that the edges themselves are allowed.
func TestLoadBounds(t *testing.T) {
	for _, tc := range []struct {
		key, value string
		ok         bool
	}{
		{"T", "2", false}, {"T", "3", true}, {"T", "50", true},
		{"RETENTION_DAYS", "91", false}, {"RETENTION_DAYS", "90", true}, {"RETENTION_DAYS", "1", true},
	} {
		m := required()
		m[tc.key] = tc.value
		if _, err := load(envOf(m)); (err == nil) != tc.ok {
			t.Errorf("%s=%s: err = %v, want ok %v", tc.key, tc.value, err, tc.ok)
		}
	}
}

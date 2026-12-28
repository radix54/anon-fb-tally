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
	if c.RetentionDays != 90 {
		t.Fatalf("retention = %d days", c.RetentionDays)
	}
}

func TestLoadOverrides(t *testing.T) {
	m := required()
	for k, v := range map[string]string{"DB_HOST": "db", "DB_NAME": "x", "K_M_FILE": "/k", "RETENTION_DAYS": "30"} {
		m[k] = v
	}
	c, err := load(envOf(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.DB.Host != "db" || c.DB.Name != "x" || c.KMFile != "/k" || c.RetentionDays != 30 {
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

// TestLoadChecksRetention checks that RETENTION_DAYS is from 1 to 90.
func TestLoadChecksRetention(t *testing.T) {
	for value, ok := range map[string]bool{
		"1": true, "90": true, "91": false, "0": false, "-1": false, "90d": false, "2.5": false,
	} {
		m := required()
		m["RETENTION_DAYS"] = value
		if _, err := load(envOf(m)); (err == nil) != ok {
			t.Errorf("RETENTION_DAYS=%s: err = %v, want ok %v", value, err, ok)
		}
	}
}

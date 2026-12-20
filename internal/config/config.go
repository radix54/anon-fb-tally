// Package config reads the service configuration from the environment.
// Secrets are never passed as values: only paths to Docker secret files.
package config

import (
	"fmt"
	"os"
)

// Config is the service configuration.
type Config struct {
	DBHost         string // Postgres host
	DBName         string // database name
	DBUser         string // database role
	DBPasswordFile string // Docker secret with the role's password
	KMFile         string // k_M, 32 raw bytes (D11)
	RetentionDays  string // retention after close (D16)
	Threshold      string // t, the same for every round (D23); must equal round's
}

// Load reads the configuration and checks that required values are set.
func Load() (Config, error) {
	c := Config{
		DBHost:         env("DB_HOST", "postgres"),
		DBName:         env("DB_NAME", "apocm"),
		DBUser:         env("DB_USER", ""),
		DBPasswordFile: env("DB_PASSWORD_FILE", ""),
		KMFile:         env("K_M_FILE", "/run/secrets/k_m"),
		RetentionDays:  env("RETENTION_DAYS", "90"),
		Threshold:      env("T", "3"),
	}
	if c.DBUser == "" {
		return Config{}, fmt.Errorf("config: DB_USER is required")
	}
	if c.DBPasswordFile == "" {
		return Config{}, fmt.Errorf("config: DB_PASSWORD_FILE is required")
	}
	return c, nil
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

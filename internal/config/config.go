// Package config reads the worker configuration from the environment.
// Secrets are never passed as values: only paths to Docker secret files.
//
// RETENTION_DAYS may be made shorter than its default, never longer: Load
// refuses a value above the bound below.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/radix54/anon-fb-service/db"
)

// MaxRetentionDays is the ceiling of RETENTION_DAYS. Short retention limits what
// a compromised enrollment-service, or a later quantum computer, can link.
const MaxRetentionDays = 90

// Config is the worker configuration. It has no listen address: tally-worker
// serves no HTTP route.
type Config struct {
	DB            db.Config // the database and the tally_svc role
	KMFile        string    // k_M, 32 raw bytes; wraps each round's k_eph
	RetentionDays int       // RETENTION_DAYS, how long a closed round is kept
}

// Load reads the configuration from the process environment and checks it.
func Load() (Config, error) { return load(os.Getenv) }

// load reads the configuration through getenv; an empty value means unset.
// The number is parsed here, so a bad value stops the worker at start.
func load(getenv func(string) string) (Config, error) {
	env := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}
	c := Config{
		DB: db.Config{
			Host:         env("DB_HOST", "postgres"),
			Name:         env("DB_NAME", "apocm"),
			User:         env("DB_USER", ""),
			PasswordFile: env("DB_PASSWORD_FILE", ""),
		},
		KMFile: env("K_M_FILE", "/run/secrets/k_m"),
	}
	if c.DB.User == "" {
		return Config{}, errors.New("config: DB_USER is required")
	}
	if c.DB.PasswordFile == "" {
		return Config{}, errors.New("config: DB_PASSWORD_FILE is required")
	}
	var err error
	if c.RetentionDays, err = positiveInt("RETENTION_DAYS", env("RETENTION_DAYS", "90")); err != nil {
		return Config{}, err
	}
	if c.RetentionDays > MaxRetentionDays {
		return Config{}, fmt.Errorf("config: RETENTION_DAYS=%d is above the ceiling of %d", c.RetentionDays, MaxRetentionDays)
	}
	return c, nil
}

// positiveInt parses value, the setting named key, as a decimal integer of at
// least 1.
func positiveInt(key, value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("config: %s must be a positive integer", key)
	}
	return n, nil
}

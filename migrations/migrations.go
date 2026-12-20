// Package migrations embeds tally-worker's SQL migrations, which the worker
// applies to the submissions schema when it starts.
package migrations

import "embed"

// Files holds the NNNN_name.up.sql files.
//
//go:embed *.up.sql
var Files embed.FS

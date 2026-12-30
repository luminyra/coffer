// Package migrations contains the original Coffer PostgreSQL schema.
//
// A migration that was released is frozen: cask keeps the checksum of the whole
// file, comments included, and a deployed coffer does not start with another. Put
// every change in a new file with the next number.
package migrations

import "embed"

// FS holds the versioned SQL migrations.
//
//go:embed *.sql
var FS embed.FS

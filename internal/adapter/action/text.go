package action

import "github.com/luminyra/coffer/internal/domain"

// Mark is a character that a reader may not see, or that may cover others.
type Mark = domain.Mark

func misleads(r rune) bool { return domain.Misleads(r) }

// Hidden returns the characters of s that a reader may not see, and the
// combining marks after the third in a row, which may cover other text.
func Hidden(s string) (marks []Mark, total int) { return domain.Hidden(s) }

// OneLine reports whether s is a line of text without a character that Bind refuses.
func OneLine(s string) bool { return domain.OneLine(s) }

// Legible returns a name that others chose for display with misleading runes replaced.
func Legible(name string) string { return domain.Legible(name) }

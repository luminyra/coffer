package domain

import (
	"fmt"
	"unicode"

	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// maxMarks is how many characters Hidden lists.
const maxMarks = 100

// refusedRunes are the characters that no text may hold, besides controls.
var refusedRunes = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x2028, Hi: 0x2029, Stride: 1}, // line and paragraph separators
		{Lo: 0x206a, Hi: 0x206f, Stride: 1}, // deprecated formatting
		{Lo: 0xfdd0, Hi: 0xfdef, Stride: 1}, // not characters
		{Lo: 0xfeff, Hi: 0xfeff, Stride: 1}, // byte order mark
		{Lo: 0xfff0, Hi: 0xfffb, Stride: 1}, // unassigned, and annotations
	},
	R32: []unicode.Range32{
		{Lo: 0xe0000, Hi: 0xe00ff, Stride: 1}, // tags: a hidden copy of ASCII
		{Lo: 0xe01f0, Hi: 0xe0fff, Stride: 1}, // unassigned and never shown
	},
}

// Misleads reports whether r has no use but to hide something or to make a
// line read differently from what it says.
func Misleads(r rune) bool {
	return r == unicode.ReplacementChar || r&0xfffe == 0xfffe || unicode.IsControl(r) ||
		unicode.In(r, unicode.Bidi_Control, refusedRunes)
}

// blankRunes are the characters that show as nothing, or as a space, without
// being formatting. The spaces of unicode.Zs are listed apart.
var blankRunes = &unicode.RangeTable{R16: []unicode.Range16{
	{Lo: 0x034f, Hi: 0x034f, Stride: 1}, // combining grapheme joiner
	{Lo: 0x115f, Hi: 0x1160, Stride: 1}, // Hangul fillers
	{Lo: 0x17b4, Hi: 0x17b5, Stride: 1}, // Khmer inherent vowels
	{Lo: 0x2800, Hi: 0x2800, Stride: 1}, // empty Braille pattern
	{Lo: 0x2d7f, Hi: 0x2d7f, Stride: 1}, // Tifinagh consonant joiner
	{Lo: 0x3164, Hi: 0x3164, Stride: 1}, // Hangul filler
	{Lo: 0xffa0, Hi: 0xffa0, Stride: 1}, // half-width Hangul filler
	{Lo: 0xfffc, Hi: 0xfffc, Stride: 1}, // stands for an object
}, R32: []unicode.Range32{
	{Lo: 0x16fe4, Hi: 0x16fe4, Stride: 1}, // Khitan filler
	{Lo: 0x1d159, Hi: 0x1d159, Stride: 1}, // musical null notehead
}}

// hides reports whether a reader may not see that r is there: it is
// invisible, no font needs to have it, or it is a space other than the
// usual one.
func hides(r rune) bool {
	if r == ' ' || r == '\n' || r == '\t' || r == '\r' {
		return false
	}
	return Misleads(r) || unicode.In(r, unicode.Cf, unicode.Zs, unicode.Variation_Selector, blankRunes) ||
		!unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z)
}

// maxStacked is how many marks one character may carry before the rest are
// pointed out.
const maxStacked = 3

// Mark is a character that a reader may not see, or that may cover others.
type Mark struct {
	// At is its position in the text, in characters from 0.
	At int
	// Code names it, such as U+200B.
	Code string
}

// Hidden returns the characters of s that a reader may not see, and the
// combining marks after the third in a row, which may cover other text: at
// most the first 100, and how many there are.
func Hidden(s string) (marks []Mark, total int) {
	at, stacked := 0, 0
	for _, r := range s {
		hidden := hides(r)
		if unicode.Is(unicode.M, r) {
			stacked++
		} else if !hidden {
			stacked = 0
		}
		if hidden || stacked > maxStacked && unicode.Is(unicode.M, r) {
			total++
			if len(marks) < maxMarks {
				marks = append(marks, Mark{At: at, Code: fmt.Sprintf("U+%04X", r)})
			}
		}
		at++
	}
	return marks, total
}

// HiddenMarks points out the characters in texts that a reader may not see.
// It returns nil if there are none.
func HiddenMarks(texts map[string]string) map[string]coffersdk.Hidden {
	var out map[string]coffersdk.Hidden
	for name, text := range texts {
		marks, count := Hidden(text)
		if count == 0 {
			continue
		}
		h := coffersdk.Hidden{Count: count}
		for _, m := range marks {
			h.Marks = append(h.Marks, coffersdk.Mark(m))
		}
		if out == nil {
			out = map[string]coffersdk.Hidden{}
		}
		out[name] = h
	}
	return out
}

// OneLine reports whether s is a line of text without a character that Bind
// refuses.
func OneLine(s string) bool {
	for _, r := range s {
		if Misleads(r) {
			return false
		}
	}
	return true
}

// Legible returns a name that others chose for display: characters that
// Bind refuses, which could make it read like another name, are replaced
// with U+FFFD.
func Legible(name string) string {
	out := []rune(name)
	for i, r := range out {
		if Misleads(r) {
			out[i] = unicode.ReplacementChar
		}
	}
	return string(out)
}

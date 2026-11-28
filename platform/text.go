package platform

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clip cuts s to at most limit bytes (limit ≥ 3) on a rune boundary, marking the cut with "…".
func Clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	const mark = "…"
	n := max(limit-len(mark), 0)
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + mark
}

// Sentence turns a Go-style error into page text: capitalised and ending in punctuation.
// A string starting with "curl " keeps its case, since curl is a command's name.
func Sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if r, size := utf8.DecodeRuneInString(s); unicode.IsLower(r) && !strings.HasPrefix(s, "curl ") {
		s = string(unicode.ToUpper(r)) + s[size:]
	}
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") {
		s += "."
	}
	return s
}

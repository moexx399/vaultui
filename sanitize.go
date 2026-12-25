package main

import (
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"
)

// clean makes a string from a server safe to show on one line: whitespace
// control characters become spaces, and any other control character (C0, C1,
// ESC, DEL), which a terminal could act on, becomes U+FFFD. Replacing rather
// than dropping them keeps a name with one distinct from a name without.
func clean(s string) string { return replaceControls(s, "") }

// cleanText is clean for multi-line policy text: it keeps newlines and tabs.
func cleanText(s string) string {
	return replaceControls(strings.ReplaceAll(s, "\r\n", "\n"), "\n\t")
}

func replaceControls(s, keep string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case !unicode.IsControl(r) || strings.ContainsRune(keep, r):
			return r
		case unicode.IsSpace(r):
			return ' '
		}
		return unicode.ReplacementChar
	}, s)
}

// renderErr shows err, which may quote a server's response, wrapped to width
// (0 for no wrapping).
func renderErr(err error, width int) string {
	text := strings.Join(strings.Fields(clean(err.Error())), " ")
	return errSt.Render(lipgloss.NewStyle().Width(max(0, width)).Render(text))
}

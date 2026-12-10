package pdf

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// fitPrefix gives the longest prefix that fits: it fits, and one more rune
// would not. Zero-width runes (U+200B, check marks) and substitutes that are
// two glyphs wide (→) are measured as Width measures them.
func TestFitPrefixIsTheLongestPrefixThatFits(t *testing.T) {
	zw := string(rune(0x200b))
	words := []string{
		"a_token_without_any_space",
		"WWWW" + zw + zw + zw + "WWWW",
		"café→naïve✔日本—x✓",
		zw + zw + zw,
		"iiiiiiiiiiiiiiiiiiii",
	}
	for _, f := range []Font{Regular, Bold, Mono} {
		sp := Span{Font: f, Size: 10}
		for _, s := range words {
			for w := 0.0; w <= 120; w += 2.5 {
				p := fitPrefix(sp, s, w)
				if !strings.HasPrefix(s, p) || !utf8.ValidString(p) {
					t.Fatalf("fitPrefix(%q, %v) = %q is not a whole-rune prefix", s, w, p)
				}
				if p != "" && Width(f, 10, p) > w {
					t.Errorf("fitPrefix(%q, %v) = %q is %.2f wide", s, w, p, Width(f, 10, p))
				}
				if len(p) < len(s) {
					_, n := utf8.DecodeRuneInString(s[len(p):])
					if Width(f, 10, s[:len(p)+n]) <= w {
						t.Errorf("fitPrefix(%q, %v) = %q stops short: one more rune fits", s, w, p)
					}
				}
			}
		}
	}
}

// A word with a long run of zero-width runes, or a very long word, is cut in
// time in step with its length: nothing measures the whole prefix again for
// every rune, or the rest of the word again for every cut.
func TestWrapCutsLongWordsQuickly(t *testing.T) {
	zw := string(rune(0x200b))
	words := map[string]string{
		"zero-width run": strings.Repeat("W", 17) + strings.Repeat(zw, 300000) + strings.Repeat("W", 18),
		"long word":      strings.Repeat("i", 1<<20),
	}
	for name, word := range words {
		done := make(chan []Line, 1)
		go func() { done <- Wrap([]Span{{Text: word, Size: 10}}, 60) }()
		select {
		case lines := <-done:
			var got strings.Builder
			for i, l := range lines {
				if l.Width > 60.01 {
					t.Fatalf("%s: line %d is %.2f wide, more than 60", name, i, l.Width)
				}
				for _, p := range l.pieces {
					got.WriteString(p.text)
				}
			}
			if got.String() != word {
				t.Errorf("%s: the cut pieces do not add up to the word", name)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: Wrap took more than 20s to cut one word", name)
		}
	}
}

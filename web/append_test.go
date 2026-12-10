package web

import (
	"path"
	"regexp"
	"strings"
	"testing"
)

// The DOM's own append, prepend, replaceChildren, before, after and replaceWith write null,
// undefined and false onto the page as the words "null", "undefined" and "false"; h() and fill()
// in dom.js skip them. In 0.10.0 a fixed fix's page showed "null" under its cards this way. This
// reads every such native call in the embedded scripts and refuses an argument that can be null:
// a bare null, undefined or false, a conditional or || with such a branch, a && that may not be
// met, a spread that keeps nulls, or a call to a function (of the same file, or imported by name)
// that can return null or nothing. Children that may be absent go through fill() or h().
func TestNativeAppendIsNeverGivenNull(t *testing.T) {
	files := embedded(t)
	masked := map[string]string{}
	for name, body := range files {
		if strings.HasSuffix(name, ".js") {
			masked[name] = maskJS(body)
		}
	}
	nullable := map[string]map[string]bool{} // file -> function names that can return null
	for name, code := range masked {
		nullable[name] = nullableFuncs(code)
	}
	calls := 0
	for name, code := range masked {
		known := map[string]bool{}
		for fn := range nullable[name] {
			known[fn] = true
		}
		for _, m := range importNames.FindAllStringSubmatch(files[name], -1) {
			from := path.Join(path.Dir(name), m[2])
			for _, n := range strings.Split(m[1], ",") {
				if n = strings.TrimSpace(n); nullable[from][n] {
					known[n] = true
				}
			}
		}
		for _, loc := range nativeAppend.FindAllStringSubmatchIndex(code, -1) {
			calls++
			open := loc[1] - 1
			end := matchClose(code, open)
			for _, a := range splitTop(code, open+1, end) {
				if why := nullableArg(code[a[0]:a[1]], known); why != "" {
					at := a[0] + len(code[a[0]:a[1]]) - len(strings.TrimLeft(code[a[0]:a[1]], " \t\r\n"))
					t.Errorf("%s:%d: .%s() is given %q, which can be %s; use fill() or h(), which skip it",
						name, 1+strings.Count(code[:at], "\n"), code[loc[2]:loc[3]], oneLine(files[name][a[0]:a[1]]), why)
				}
			}
		}
	}
	if calls < 20 {
		t.Fatalf("only %d native append calls found: the scanner is broken", calls)
	}
}

// The scanner itself, on the shapes that matter.
func TestNullableArgScanner(t *testing.T) {
	for _, c := range []struct {
		src  string
		want bool // some argument of el.append() is flagged
	}{
		{`el.append(a, b ? h('p') : null)`, true}, // the 0.10.0 bug
		{`el.append(open ? h('a') : f.x === 'y' ? h('b') : null)`, true},
		{`el.append(x && h('p'))`, true},
		{`el.append(x || undefined)`, true},
		{`el.append(null)`, true},
		{`el.append(...[a, b ? c : null])`, true},
		{`el.append(maybe()); function maybe() { if (x) return null; return h('p'); }`, true},
		{`el.append(maybe()); function maybe() { return x ? h('p') : null; }`, true},
		{`el.append(nothing()); function nothing() { el.textContent = ''; }`, true},
		{`el.append(h('p', null, x ? 'a' : null), 'text', y)`, false},
		{`el.append(...[a, b ? c : null].filter(Boolean))`, false},
		{`el.append(x != null ? h('a') : h('b'), a && b ? h('c') : h('d'))`, false},
		{`el.append(sure()); function sure() { const f = (v) => { return null; }; return h('p', null, f(1)); }`, false},
		{"el.append(`${a ? 'x' : null}`, '(not) a call: x ? y : null', /re(/.test(s) ? h('a') : h('b'))", false},
	} {
		code := maskJS(c.src)
		got := false
		for _, loc := range nativeAppend.FindAllStringIndex(code, -1) {
			end := matchClose(code, loc[1]-1)
			for _, a := range splitTop(code, loc[1], end) {
				if nullableArg(code[a[0]:a[1]], nullableFuncs(code)) != "" {
					got = true
				}
			}
		}
		if got != c.want {
			t.Errorf("flagged=%v, want %v: %s", got, c.want, c.src)
		}
	}
}

var (
	nativeAppend = regexp.MustCompile(`\.(append|prepend|replaceChildren|before|after|replaceWith)\(`)
	importNames  = regexp.MustCompile(`import\s*\{([^}]*)\}\s*from\s*'([^']+)'`)
	funcDecl     = regexp.MustCompile(`(\basync\s+)?\bfunction\s+([A-Za-z_$][\w$]*)\s*\(`)
	nestedFunc   = regexp.MustCompile(`=>\s*\{|\bfunction\b[^(]*\(`)
	returnStmt   = regexp.MustCompile(`\breturn\b`)
	nullishWord  = regexp.MustCompile(`\b(null|undefined|false)\b`)
	wholeCall    = regexp.MustCompile(`^(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(\s*\)$`)
	filtered     = regexp.MustCompile(`\.filter\(\s*Boolean\s*\)$`)
	arrowNull    = regexp.MustCompile(`=>\s*null\b`)
)

// nullableArg says what an argument (masked source) can be that the DOM would print, or "".
func nullableArg(arg string, nullableFns map[string]bool) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return ""
	}
	if rest, ok := strings.CutPrefix(arg, "..."); ok {
		rest = strings.TrimSpace(rest)
		if filtered.MatchString(rest) {
			return ""
		}
		if strings.HasPrefix(rest, "[") && matchClose(rest, 0) == len(rest)-1 {
			for _, a := range splitTop(rest, 1, len(rest)-1) {
				if why := nullableArg(rest[a[0]:a[1]], nullableFns); why != "" {
					return why
				}
			}
			return ""
		}
		if strings.Contains(rest, "return null") || arrowNull.MatchString(rest) {
			return "null (a spread that is not filtered)"
		}
		return ""
	}
	top := flatten(arg)
	if m := wholeCall.FindStringSubmatch(top); m != nil && nullableFns[m[1]] {
		return "null (" + m[1] + " can return null or nothing)"
	}
	if why := nullishAtTop(top); why != "" {
		return why
	}
	if strings.Contains(top, "&&") && !hasTernary(top) {
		return "false (a && that is not met)"
	}
	return ""
}

// nullishAtTop finds null, undefined or false at the top level of an expression, other than in a
// comparison (x != null).
func nullishAtTop(top string) string {
	for _, m := range nullishWord.FindAllStringIndex(top, -1) {
		before := strings.TrimRight(top[:m[0]], " \t\r\n")
		after := strings.TrimLeft(top[m[1]:], " \t\r\n")
		if strings.HasSuffix(before, "==") || strings.HasSuffix(before, "!=") ||
			strings.HasPrefix(after, "==") || strings.HasPrefix(after, "!=") {
			continue
		}
		return top[m[0]:m[1]]
	}
	return ""
}

func hasTernary(top string) bool {
	for i := 0; i < len(top); i++ {
		if top[i] != '?' {
			continue
		}
		if i+1 < len(top) && (top[i+1] == '.' || top[i+1] == '?') || i > 0 && top[i-1] == '?' {
			continue
		}
		return true
	}
	return false
}

// nullableFuncs names the plain functions declared in a file (masked source) that can return
// null, undefined or false, or that return nothing at all. Async functions are left out.
func nullableFuncs(code string) map[string]bool {
	out := map[string]bool{}
	for _, m := range funcDecl.FindAllStringSubmatchIndex(code, -1) {
		if m[2] >= 0 {
			continue
		}
		name := code[m[4]:m[5]]
		params := matchClose(code, m[1]-1)
		if params < 0 {
			continue
		}
		open := params + 1
		for open < len(code) && strings.ContainsRune(" \t\r\n", rune(code[open])) {
			open++
		}
		if open >= len(code) || code[open] != '{' {
			continue
		}
		end := matchClose(code, open)
		if end < 0 {
			continue
		}
		body := code[open+1 : end]
		var inner [][2]int // bodies of functions nested in this one
		for _, n := range nestedFunc.FindAllStringIndex(body, -1) {
			b := n[1] - 1
			if body[b] == '(' {
				if p := matchClose(body, b); p > 0 {
					b = strings.IndexByte(body[p:], '{')
					if b < 0 {
						continue
					}
					b += p
				}
			}
			if e := matchClose(body, b); e > 0 {
				inner = append(inner, [2]int{b, e})
			}
		}
		returns, can := 0, false
	next:
		for _, r := range returnStmt.FindAllStringIndex(body, -1) {
			for _, s := range inner {
				if r[0] > s[0] && r[0] < s[1] {
					continue next
				}
			}
			returns++
			expr := strings.TrimSpace(body[r[1]:statementEnd(body, r[1])])
			if expr == "" || nullishAtTop(flatten(expr)) != "" {
				can = true
			}
		}
		if can || returns == 0 {
			out[name] = true
		}
	}
	return out
}

// statementEnd is where the expression starting at i ends: a ';' or an unmatched closing bracket.
func statementEnd(code string, i int) int {
	depth := 0
	for ; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			depth--
		case ';':
			if depth == 0 {
				return i
			}
		}
	}
	return i
}

// matchClose returns the index of the bracket closing the one at open, or -1.
func matchClose(code string, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitTop splits code[from:to] at its top-level commas.
func splitTop(code string, from, to int) [][2]int {
	if to < from {
		return nil
	}
	var out [][2]int
	depth, start := 0, from
	for i := from; i < to; i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, [2]int{start, i})
				start = i + 1
			}
		}
	}
	return append(out, [2]int{start, to})
}

// flatten blanks what is inside brackets, so only an expression's top level is left.
func flatten(expr string) string {
	b := []byte(expr)
	depth := 0
	for i, c := range b {
		switch c {
		case ')', ']', '}':
			depth--
		}
		if depth > 0 {
			b[i] = ' '
		}
		switch c {
		case '(', '[', '{':
			depth++
		}
	}
	return string(b)
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 90 {
		s = s[:87] + "..."
	}
	return s
}

// maskJS blanks comments and the insides of strings, template literals and regular expressions,
// keeping every offset and line break, so brackets and commas can be counted on what is left.
func maskJS(src string) string {
	out := []byte(src)
	blank := func(from, to int) {
		for k := from; k < to && k < len(out); k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}
	isIdent := func(c byte) bool {
		return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	// A '/' starts a regular expression where an operand is expected.
	regexHere := func(i int) bool {
		j := i - 1
		for j >= 0 && strings.ContainsRune(" \t\r\n", rune(out[j])) {
			j--
		}
		if j < 0 || strings.IndexByte("(,=:[!&|?{};+-*%<>~^", out[j]) >= 0 {
			return true
		}
		if !isIdent(out[j]) {
			return false
		}
		k := j
		for k >= 0 && isIdent(out[k]) {
			k--
		}
		switch string(out[k+1 : j+1]) {
		case "return", "typeof", "case", "do", "else", "in", "of", "void", "yield", "await":
			return true
		}
		return false
	}
	var code func(i int, untilBrace bool) int
	template := func(i int) int { // i at the opening backtick; returns the closing one
		for j := i + 1; j < len(src); j++ {
			switch {
			case src[j] == '\\':
				j++
			case src[j] == '`':
				return j
			case src[j] == '$' && j+1 < len(src) && src[j+1] == '{':
				j = code(j+2, true)
			}
		}
		return len(src)
	}
	code = func(i int, untilBrace bool) int {
		depth := 0
		for j := i; j < len(src); j++ {
			c := src[j]
			switch {
			case c == '/' && j+1 < len(src) && src[j+1] == '/':
				e := strings.IndexByte(src[j:], '\n')
				if e < 0 {
					e = len(src) - j
				}
				blank(j, j+e)
				j += e - 1
			case c == '/' && j+1 < len(src) && src[j+1] == '*':
				e := strings.Index(src[j+2:], "*/")
				if e < 0 {
					e = len(src) - j - 2
				}
				blank(j, j+e+4)
				j += e + 3
			case c == '\'' || c == '"':
				k := j + 1
				for k < len(src) && src[k] != c && src[k] != '\n' {
					if src[k] == '\\' {
						k++
					}
					k++
				}
				blank(j+1, k)
				j = k
			case c == '`':
				k := template(j)
				blank(j+1, k)
				j = k
			case c == '/' && regexHere(j):
				k, class := j+1, false
				for k < len(src) && src[k] != '\n' && (class || src[k] != '/') {
					switch src[k] {
					case '\\':
						k++
					case '[':
						class = true
					case ']':
						class = false
					}
					k++
				}
				blank(j+1, k)
				j = k
			case c == '{':
				depth++
			case c == '}':
				if untilBrace && depth == 0 {
					return j
				}
				depth--
			}
		}
		return len(src)
	}
	code(0, false)
	return string(out)
}

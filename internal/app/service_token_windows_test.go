package app

import (
	"slices"
	"testing"
)

// The automation token never reaches the service's command line: install and the move of an
// older install's token take out every form of --token that serve accepts.
func TestSplitServiceTokenTakesOutEveryForm(t *testing.T) {
	const tok = "made-up-token-0123456789"
	for _, c := range []struct {
		args, rest []string
		token      string
		found      bool
	}{
		{nil, nil, "", false},
		{[]string{"--sign-in", "on"}, []string{"--sign-in", "on"}, "", false},
		{[]string{"--sign-in", "on", "--token", tok}, []string{"--sign-in", "on"}, tok, true},
		{[]string{"-token", tok, "--port", "9000"}, []string{"--port", "9000"}, tok, true},
		{[]string{"--token=" + tok}, nil, tok, true},
		{[]string{"-token=" + tok, "--mcp"}, []string{"--mcp"}, tok, true},
		{[]string{"service", "run", "--db", `C:\ProgramData\CipherHorizon\cipherhorizon.db`, "--token", tok},
			[]string{"service", "run", "--db", `C:\ProgramData\CipherHorizon\cipherhorizon.db`}, tok, true},
		// serve keeps the last one given
		{[]string{"--token", "first-made-up-token", "--token=" + tok}, nil, tok, true},
		// a value that starts with a dash is still the value, as in serve
		{[]string{"--token", "-" + tok, "--mcp"}, []string{"--mcp"}, "-" + tok, true},
		// "--token=" sets no token
		{[]string{"--token="}, nil, "", true},
		// no value: left for serve to refuse
		{[]string{"--sign-in", "on", "--token"}, []string{"--sign-in", "on", "--token"}, "", false},
		// after "--" nothing is an option
		{[]string{"--", "--token", tok}, []string{"--", "--token", tok}, "", false},
		// other options that merely start with "token" are not it
		{[]string{"--tokens", "x", "--token-file=y"}, []string{"--tokens", "x", "--token-file=y"}, "", false},
	} {
		rest, token, found := splitServiceToken(c.args, nil)
		if !slices.Equal(rest, c.rest) || token != c.token || found != c.found {
			t.Errorf("splitServiceToken(%q) = %q, %q, %v; want %q, %q, %v", c.args, rest, token, found, c.rest, c.token, c.found)
		}
		for _, a := range rest {
			if c.found && a == tok {
				t.Errorf("splitServiceToken(%q) left the token in %q", c.args, rest)
			}
		}
	}
}

// "service status" shows where a token is, never its value.
func TestSplitServiceTokenHidesTheValue(t *testing.T) {
	const tok = "made-up-token-0123456789"
	hidden := []string{"--token=(hidden)"}
	rest, _, found := splitServiceToken([]string{"--sign-in", "on", "--token", tok, "--port=9000", "-token=" + tok}, hidden)
	want := []string{"--sign-in", "on", "--token=(hidden)", "--port=9000", "--token=(hidden)"}
	if !found || !slices.Equal(rest, want) {
		t.Errorf("got %q, %v; want %q, true", rest, found, want)
	}
}

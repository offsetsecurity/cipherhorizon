package tlsprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// httpReadBudget caps how much of an HTTP response checkHSTS reads, so a
// misbehaving server cannot use this check to exhaust memory.
const httpReadBudget = 8 << 10 // 8 KiB

// checkHSTS sends one minimal HTTP/1.1 request over an already-established TLS
// connection and returns the Strict-Transport-Security header values of the
// response. It sends nothing else: no body, no other header is acted on, and a
// Location header is never followed (a redirect could point off-target).
//
// The result is nil when the connection does not appear to be speaking HTTP at
// all (the reply is not a valid HTTP status line, or the service closed the
// connection without a word, as a service of another protocol does with a
// request it cannot read). A non-nil result with no values means "a response
// arrived and lacked the header". No reply before the read timed out or the
// connection was reset is an error: it shows neither that the service is not
// HTTP nor what its header is.
func checkHSTS(conn *tls.Conn, host string) (*HSTSResult, error) {
	// The host goes into the request as a header value: anything that could end the line or the
	// header is refused, so the check can never send more than this one request.
	if host == "" || strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return nil, fmt.Errorf("not sending the request: host %q contains spaces or control characters", host)
	}
	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, fmt.Errorf("writing request: %w", err)
	}

	var buf bytes.Buffer
	var readErr error
	chunk := make([]byte, 4096)
	for buf.Len() < httpReadBudget {
		n, err := conn.Read(chunk)
		if n > 0 {
			if room := httpReadBudget - buf.Len(); n > room {
				n = room
			}
			buf.Write(chunk[:n])
		}
		if err != nil {
			readErr = err
			break // EOF or timeout: parse whatever arrived
		}
	}
	if buf.Len() == 0 && readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, fmt.Errorf("no answer to the HTTP request: %w", readErr)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte("HTTP/1.")) {
		return nil, nil //nolint:nilnil // "not speaking HTTP" is unknown, not an error
	}

	var values []string
	sc := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
	sc.Scan() // status line, already checked above
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break // end of headers
		}
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "Strict-Transport-Security") {
			values = append(values, value)
		}
	}
	return ParseHSTS(values), nil
}

// notHTTP is the reason given when the service answered, but not with HTTP.
const notHTTP = "the service did not answer with an HTTP response"

// hstsCheck opens one additional TLS connection — only ever called when
// Options.HTTPChecks is set — and reads the Strict-Transport-Security header.
// Any failure short of a genuine HTTP response returns nil and a reason.
func (p *prober) hstsCheck(ctx context.Context) (*HSTSResult, string) {
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: p.target.SNI, //nolint:gosec // reading a header, not trusting the identity
		MinVersion: tls.VersionTLS10, NextProtos: []string{"http/1.1"}}
	conn, release, err := p.connect(ctx)
	if err != nil {
		p.note("HSTS check: connecting: %v", err)
		return nil, "connecting failed: " + err.Error()
	}
	defer release()
	tc := tls.Client(conn, cfg)
	defer tc.Close() //nolint:errcheck // probe connection
	if err := tc.HandshakeContext(ctx); err != nil {
		p.note("HSTS check: handshake: %v", err)
		return nil, "handshake failed: " + err.Error()
	}

	host := p.target.SNI
	if host == "" {
		host = p.target.Host
	}
	res, err := checkHSTS(tc, host)
	if err != nil {
		p.note("HSTS check: %v", err)
		return nil, err.Error()
	}
	if res == nil {
		p.note("HSTS check: the connection did not answer with an HTTP response")
		return nil, notHTTP
	}
	return res, ""
}

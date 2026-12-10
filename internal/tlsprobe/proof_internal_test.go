package tlsprobe

import (
	"crypto/tls"
	"testing"
)

// A failed handshake proves the server's key only when the server asked for a client certificate,
// which crypto/tls reaches only after a signed key exchange: TLS 1.3, or a TLS 1.2 ECDHE suite. A
// TLS 1.2 RSA key exchange signs nothing.
func TestKeyProvenBeforeFailure(t *testing.T) {
	for _, c := range []struct {
		name  string
		asked bool
		st    *tls.ConnectionState
		want  bool
	}{
		{"TLS 1.3", true, &tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}, true},
		{"TLS 1.2 ECDHE", true, &tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}, true},
		{"TLS 1.2 RSA key exchange", true, &tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_AES_128_GCM_SHA256}, false},
		{"not asked", false, &tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}, false},
		{"no state", true, nil, false},
	} {
		if got := keyProvenBeforeFailure(c.asked, c.st); got != c.want {
			t.Errorf("%s: keyProvenBeforeFailure = %v, want %v", c.name, got, c.want)
		}
	}
}

package tlsprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/offsetsecurity/cipherhorizon/internal/certinfo"
	"github.com/offsetsecurity/cipherhorizon/internal/pki"
	"github.com/offsetsecurity/cipherhorizon/internal/tlsprobe/registry"
	"github.com/offsetsecurity/cipherhorizon/internal/tlsprobe/wire"
	"github.com/offsetsecurity/cipherhorizon/internal/weakkey"
)

// Suite lists for the restricted TLS 1.2-and-earlier handshakes that coax a
// server into presenting its ECDSA and its RSA certificate respectively.
var (
	ecdsaSuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	}
	rsaSuites = []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	}
)

// certificates completes real handshakes with crypto/tls to read the certificate
// chain (encrypted in TLS 1.3, so the raw probes cannot see it) and to record
// what a current client negotiates. Verification is done separately, after the
// handshake, so an untrusted or expired certificate is reported rather than
// refused.
//
// The returned *bool is whether the server asked for a client certificate
// (mTLS) during the first (tls-default) attempt: crypto/tls only calls
// GetClientCertificate when the server sends a CertificateRequest, so setting
// it turns "did the server ask" into something observable independent of
// whether the handshake goes on to succeed or fail for lack of one. An empty
// certificate is returned from the callback so the handshake proceeds as far
// as the server allows; no real client certificate is ever presented.
//
// true is returned the moment the server asks, even if the handshake then
// fails (an mTLS-required server correctly rejecting an empty certificate is
// itself the observation). false is returned only when the handshake
// succeeded outright — a complete handshake with no request is proof none was
// sent. Anything else (the handshake failed for some other reason before or
// without a request) is nil: unknown, not "no."
func (p *prober) certificates(ctx context.Context, legacy map[wire.Version]*legacyEnum) ([]CertResult, *Negotiated, *bool, string) {
	type attempt struct {
		source string
		cfg    *tls.Config
	}
	base := func() *tls.Config {
		return &tls.Config{InsecureSkipVerify: true, ServerName: p.target.SNI, //nolint:gosec // verified explicitly below
			MinVersion: tls.VersionTLS10, NextProtos: []string{"h2", "http/1.1"}}
	}
	p.clientConfig = base

	var clientCertRequested bool
	first := base()
	first.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		clientCertRequested = true
		return &tls.Certificate{}, nil
	}
	attempts := []attempt{{"tls-default", first}}
	if len(legacy) > 0 {
		ec, rs := base(), base()
		ec.MaxVersion, ec.CipherSuites = tls.VersionTLS12, ecdsaSuites
		rs.MaxVersion, rs.CipherSuites = tls.VersionTLS12, rsaSuites
		attempts = append(attempts, attempt{"tls1.2-ecdsa", ec}, attempt{"tls1.2-rsa", rs})
	}
	// Without server_name: what a client that sends no SNI (old clients, scanners,
	// direct-to-address connections) is served (REQ-TCHN-1).
	if p.target.SNI != "" {
		nosni := base()
		nosni.ServerName = ""
		attempts = append(attempts, attempt{"no-sni", nosni})
	}
	// Whether the server asked each attempt for a client certificate: crypto/tls asks only once the
	// server has proved its key (keyProvenBeforeFailure), so a server that then refuses the empty
	// certificate has still shown that it holds the key.
	asked := make([]bool, len(attempts))
	for i := range attempts {
		ask := attempts[i].cfg.GetClientCertificate
		attempts[i].cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked[i] = true
			if ask != nil {
				return ask(cri)
			}
			return &tls.Certificate{}, nil
		}
	}

	var (
		results     []CertResult
		negotiated  *Negotiated
		firstErr    error
		firstDone   bool
		byLeaf      = map[string]int{}
		defaultFP   string
		noSNI       string
		noSNIState  *tls.ConnectionState
		noSNIKey    string
		noSNIProven bool
	)
	for i, a := range attempts {
		if ctx.Err() != nil {
			break
		}
		state, err := p.handshake(ctx, a.cfg)
		proven := err == nil || keyProvenBeforeFailure(asked[i], state)
		if i == 0 {
			negotiated = negotiatedFrom(state, err)
			firstErr, firstDone = err, true
		}
		if state == nil || len(state.PeerCertificates) == 0 {
			if a.source == "no-sni" {
				noSNI = "failed"
			}
			continue
		}
		fp := sha256.Sum256(state.PeerCertificates[0].Raw)
		key := hex.EncodeToString(fp[:])
		if i == 0 {
			defaultFP = key
		}
		if a.source == "no-sni" {
			// Judged after the raw chains are in: the default handshake may have failed.
			noSNIState, noSNIKey, noSNIProven = state, key, proven
			continue
		}
		if idx, seen := byLeaf[key]; seen {
			results[idx].Source += ", " + a.source
			p.mergeRevocation(&results[idx], state)
			if proven {
				results[idx].KeyUnproven = false
			}
			continue
		}
		byLeaf[key] = len(results)
		results = append(results, p.describeChain(ctx, a.source, state, proven))
	}

	// Chains Go's TLS client could not reach (suites it does not offer, or a
	// certificate the server keeps for clients that offer only RSA) are read from
	// the raw flights of the suite enumeration, newest version first.
	for _, v := range []wire.Version{wire.VersionTLS12, wire.VersionTLS11, wire.VersionTLS10, wire.VersionSSL30} {
		e := legacy[v]
		if e == nil {
			continue
		}
		for _, rc := range e.chains {
			if ctx.Err() != nil {
				p.incomplete.Store(true)
				break
			}
			fp := sha256.Sum256(rc.ders[0])
			key := hex.EncodeToString(fp[:])
			if _, seen := byLeaf[key]; seen {
				continue
			}
			ders := rc.ders
			if len(ders) > pki.MaxServedCerts {
				p.note("%s: a raw flight carried %d certificates; the first %d were analysed", v, len(ders), pki.MaxServedCerts)
				ders = ders[:pki.MaxServedCerts]
			}
			var certs []*x509.Certificate
			for _, der := range ders {
				c, err := x509.ParseCertificate(der)
				if err != nil {
					break
				}
				certs = append(certs, c)
			}
			if len(certs) == 0 {
				p.note("%s: a certificate in a raw flight could not be parsed", v)
				continue
			}
			source := "raw-" + strings.ToLower(v.String())
			if s, ok := registry.SuiteByID(rc.suite); ok {
				source += ", " + s.Name
			}
			byLeaf[key] = len(results)
			if defaultFP == "" {
				defaultFP = key
			}
			// A raw flight is read before the server proves anything: the chain is unproven.
			results = append(results, p.describeChain(ctx, source, &tls.ConnectionState{PeerCertificates: certs}, false))
		}
	}
	if noSNIState != nil {
		if _, sameAsSNI := byLeaf[noSNIKey]; sameAsSNI || noSNIKey == defaultFP {
			noSNI = "same"
		} else {
			noSNI = "different"
			r := p.describeChain(ctx, "no-sni", noSNIState, noSNIProven)
			r.NoSNI = true
			results = append(results, r)
		}
	}

	var requested *bool
	switch {
	case clientCertRequested:
		requested = &clientCertRequested
	case firstDone && firstErr == nil:
		notRequested := false
		requested = &notRequested
	}
	return results, negotiated, requested, noSNI
}

// Bounds on the raw revocation data kept from a handshake.
const (
	maxStapleBytes = 64 << 10
	maxTLSSCTs     = 32
	maxTLSSCTBytes = 4 << 10
)

// revocationData returns the stapled OCSP response and the TLS-extension SCTs,
// base64, within the bounds; anything over a bound is dropped and noted.
func (p *prober) revocationData(st *tls.ConnectionState) (string, []string) {
	var staple string
	if n := len(st.OCSPResponse); n > maxStapleBytes {
		p.note("stapled OCSP response of %d bytes ignored (limit %d)", n, maxStapleBytes)
	} else if n > 0 {
		staple = base64.StdEncoding.EncodeToString(st.OCSPResponse)
	}
	var scts []string
	for i, s := range st.SignedCertificateTimestamps {
		if i == maxTLSSCTs {
			p.note("more than %d SCTs in the TLS extension; the rest were ignored", maxTLSSCTs)
			break
		}
		if len(s) > maxTLSSCTBytes {
			continue
		}
		scts = append(scts, base64.StdEncoding.EncodeToString(s))
	}
	return staple, scts
}

// mergeRevocation fills in a staple or SCTs a later handshake for the same leaf
// returned when the first did not.
func (p *prober) mergeRevocation(r *CertResult, st *tls.ConnectionState) {
	staple, scts := p.revocationData(st)
	if r.OCSPStaple == "" {
		r.OCSPStaple = staple
	}
	if len(r.TLSSCTs) == 0 {
		r.TLSSCTs = scts
	}
}

// handshake completes one TLS handshake and returns the connection state.
func (p *prober) handshake(ctx context.Context, cfg *tls.Config) (*tls.ConnectionState, error) {
	conn, release, err := p.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	tc := tls.Client(conn, cfg)
	defer tc.Close() //nolint:errcheck // probe connection
	if err := tc.HandshakeContext(ctx); err != nil {
		// A failed handshake can still have delivered the certificates.
		st := tc.ConnectionState()
		return &st, err
	}
	st := tc.ConnectionState()
	return &st, nil
}

// keyProvenBeforeFailure reports whether a handshake the server asked a client certificate of had
// already proved, before it could fail for lack of one, that the server holds its certificate's key.
// crypto/tls asks for the client certificate only after it has checked the server's signature: in
// TLS 1.3 its CertificateVerify (and its Finished), in TLS 1.2 the signature over an ECDHE
// ServerKeyExchange. A TLS 1.2 RSA key exchange signs nothing, so there only a completed handshake
// proves the key; crypto/tls offers no other TLS 1.2 key exchange.
func keyProvenBeforeFailure(asked bool, st *tls.ConnectionState) bool {
	if !asked || st == nil {
		return false
	}
	return st.Version == tls.VersionTLS13 || strings.HasPrefix(tls.CipherSuiteName(st.CipherSuite), "TLS_ECDHE_")
}

func negotiatedFrom(st *tls.ConnectionState, err error) *Negotiated {
	n := &Negotiated{}
	if err != nil {
		n.Error = err.Error()
	}
	if st == nil || st.Version == 0 {
		return n
	}
	n.Version = wire.Version(st.Version).String()
	n.SuiteID = st.CipherSuite
	n.Suite = registry.SuiteName(st.CipherSuite)
	n.ALPN = st.NegotiatedProtocol
	n.OCSPStaple = len(st.OCSPResponse) > 0
	if st.CurveID != 0 {
		n.GroupID = uint16(st.CurveID)
		n.Group = registry.GroupName(uint16(st.CurveID))
		if g, ok := registry.GroupByID(uint16(st.CurveID)); ok {
			n.PQ = g.PQ
		}
	}
	return n
}

// maxTestedRSABits is the largest RSA modulus the weak-key tests run on (weakkey.MaxRSABits).
const maxTestedRSABits = weakkey.MaxRSABits

// keyTestable reports whether the weak-key tests run on the key of the certificate at position i
// of a served chain. The server decides how many certificates it sends and how large their keys
// are, and an elliptic-curve search alone costs about half a second per key, so the tests run only
// on the first pki.MaxServedCerts (all a chain analysis reads), only on RSA keys up to
// maxTestedRSABits, and not once the scan's time is up. A key left untested has no KeyTests, and
// the evaluation then shows the weak-key checks as not checked rather than passed.
func keyTestable(ctx context.Context, i int, pub any) bool {
	return i < pki.MaxServedCerts && ctx.Err() == nil && !weakkey.RSATooLarge(pub)
}

// describeChain describes a presented chain, keeps its raw bytes for
// evaluation, and checks its name. Trust against the bundled root stores is
// decided in evaluation, from the raw certificates; the OS store is consulted
// here only when Options.OSTrust is set. proven says whether the handshake
// that showed the chain completed, proving the server holds the leaf's key.
//
// At most pki.MaxServedCerts certificates are described. The weak-key tests run
// on the keys keyTestable allows and stop when ctx ends: the keys not tested are
// left without results, noted, and a scan cut short is marked incomplete.
func (p *prober) describeChain(ctx context.Context, source string, st *tls.ConnectionState, proven bool) CertResult {
	chain := st.PeerCertificates
	if len(chain) > pki.MaxServedCerts {
		p.note("%s: the server sent %d certificates; the first %d were analysed", source, len(chain), pki.MaxServedCerts)
		chain = chain[:pki.MaxServedCerts]
	}
	res := CertResult{Source: source, KeyUnproven: !proven}
	untested := 0
	for i, c := range chain {
		ci := describeCert(c)
		if keyTestable(ctx, i, c.PublicKey) {
			ci.KeyTests = TestKeyContext(ctx, c.PublicKey)
		}
		if ci.KeyTests == nil {
			untested++
			if ctx.Err() != nil {
				p.incomplete.Store(true)
			}
		}
		res.Chain = append(res.Chain, ci)
	}
	if untested > 0 {
		p.note("%s: weak-key tests not run on %d of the %d certificates analysed (they run on RSA keys up to %d bits, and not after the scan's time is up), so the weak-key checks are not checked",
			source, untested, len(chain), maxTestedRSABits)
	}
	leaf := chain[0]
	res.OCSPStaple, res.TLSSCTs = p.revocationData(st)

	if p.opts.OSTrust {
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			if !weakkey.RSATooLarge(c.PublicKey) { // no client verifies a signature by such a key
				inter.AddCert(c)
			}
		}
		_, err := leaf.Verify(x509.VerifyOptions{
			Intermediates: inter, CurrentTime: p.opts.Now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		res.Trusted = err == nil
		if err != nil {
			res.TrustError = err.Error()
		}
	}
	if err := leaf.VerifyHostname(p.target.Host); err != nil {
		res.NameError = err.Error()
	} else {
		res.NameMatches = true
	}
	return res
}

// ---- certificate description --------------------------------------------------------------

// describeCert describes one certificate. The facts themselves come from certinfo, the
// one place they are worked out, so a certificate a server presents and the same
// certificate a host holds have identical attributes.
func describeCert(c *x509.Certificate) CertInfo { return DescribeCertificate(c) }

// DescribeCertificate is the CertInfo the scanner records for a certificate,
// raw DER included. Exported for evaluation fixtures and importers.
func DescribeCertificate(c *x509.Certificate) CertInfo {
	f := certinfo.Describe(c)
	ci := CertInfo{
		Subject: f.Subject, Issuer: f.Issuer, SerialHex: f.SerialHex, DNSNames: f.DNSNames, IPAddresses: f.IPAddresses,
		NotBefore: f.NotBefore, NotAfter: f.NotAfter, IsCA: f.IsCA, SelfSigned: f.SelfSigned, SHA256: f.SHA256,
		PublicKey:    KeyInfo{Algorithm: f.KeyAlgorithm, OID: f.KeyOID, Bits: f.KeyBits, Curve: f.Curve},
		SignatureAlg: AlgInfo{Name: f.SigName, OID: f.SigOID},
		OCSPServers:  f.OCSPServers, IssuerURLs: f.IssuerURLs, CRLPoints: f.CRLPoints,
		OCSPMustStaple: f.OCSPMustStaple, EmbeddedSCTs: f.EmbeddedSCTs,

		DER: base64.StdEncoding.EncodeToString(c.Raw), SPKISHA256: f.SPKISHA256, KeyUsage: f.KeyUsage,
		ExtKeyUsage: f.ExtKeyUsage, Policies: f.Policies, PolicyClass: f.PolicyClass, CNOnly: f.CNOnly,
		Wildcards: f.Wildcards, LifetimeDays: f.LifetimeDays, RSAExponent: f.RSAExponent,
		SignatureParams: f.SigParams, AuthorityKeyID: f.AuthorityKey, SubjectKeyID: f.SubjectKey,
	}
	for _, e := range f.Extensions {
		ci.Extensions = append(ci.Extensions, CertExtension{OID: e.OID, Critical: e.Critical, Name: e.Name})
	}
	if bc := f.BasicConstraints; bc != nil {
		ci.BasicConstraints = &BasicConstraints{CA: bc.CA, MaxPathLen: bc.MaxPathLen}
	}
	if nc := f.NameConstraints; nc != nil {
		ci.NameConstraints = &NameConstraints{Critical: nc.Critical, Permitted: nc.Permitted, Excluded: nc.Excluded}
	}
	return ci
}

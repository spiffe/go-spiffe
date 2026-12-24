// Package withttp authenticates net/http requests with WIT-SVIDs, using the
// Workload Proof Token protocol from exp/witwpt.
//
// A client wraps its transport with NewRoundTripper, which attaches the
// credential and a freshly minted proof to every request. A server wraps its
// handler with Middleware, which verifies both, authorizes the peer, and places
// the verified credential in the request context.
//
// The WIT-SVID and its proof must travel over a server-authenticated TLS
// connection (draft-ietf-wimse-workload-creds §9.5). That channel remains the
// caller's own: this package composes over a supplied transport rather than
// building one.
package withttp

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
)

const (
	// HeaderWIT carries the WIT-SVID's compact serialization, per
	// draft-ietf-wimse-workload-creds §5.1.1. The credential MUST NOT be sent in
	// the Authorization header, which would imply bearer-token semantics.
	HeaderWIT = "Workload-Identity-Token"

	// AuthScheme is the HTTP authentication scheme carrying the Workload Proof
	// Token in the Authorization header, per draft-ietf-wimse-wpt-02 §2.
	AuthScheme = "WPT"
)

const headerAuthorization = "Authorization"

// ClientOption configures the client side of WIT authentication.
type ClientOption interface {
	configureClient(*clientConfig)
}

type clientConfig struct {
	trustedTransport bool
}

// WithTrustedTransport asserts that the channel is secure even though it is not
// https, and is required to send or accept tokens over a plaintext hop.
//
// Use it only where a secure channel is genuinely provided by other means, such
// as a sidecar that terminates TLS and forwards over loopback. Misuse cannot be
// detected here.
func WithTrustedTransport() interface {
	ClientOption
	ServerOption
} {
	return trustedTransportOption{}
}

// trustedTransportOption satisfies both option types, so the one name works on
// either side of the wire.
type trustedTransportOption struct{}

func (trustedTransportOption) configureClient(c *clientConfig) { c.trustedTransport = true }
func (trustedTransportOption) configureServer(c *serverConfig) { c.trustedTransport = true }

// NewRoundTripper returns an http.RoundTripper that attaches the source's
// WIT-SVID and a freshly minted proof to every request, then delegates to base.
// A nil base means http.DefaultTransport.
//
// A proof is minted per request rather than cached, which keeps the replay
// window at its floor.
func NewRoundTripper(source witsvid.Source, base http.RoundTripper,
	opts ...ClientOption) http.RoundTripper {
	config := &clientConfig{}
	for _, opt := range opts {
		opt.configureClient(config)
	}
	return &roundTripper{source: source, base: base, config: *config}
}

type roundTripper struct {
	source witsvid.Source
	base   http.RoundTripper
	config clientConfig
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Checked first, so a misconfigured client fails rather than leaking a
	// credential over plaintext.
	if req.URL.Scheme != "https" && !rt.config.trustedTransport {
		return nil, wrapErr(fmt.Errorf(
			"refusing to attach a WIT-SVID over %q; use https or assert WithTrustedTransport",
			req.URL.Scheme))
	}

	// The WPT occupies Authorization, so another credential cannot ride along
	// (wpt-02 §2.2). net/http sends URL userinfo as Basic credentials.
	if len(req.Header.Values(headerAuthorization)) > 0 || req.URL.User != nil {
		return nil, wrapErr(errors.New(
			"request already carries Authorization credentials, which the WPT replaces"))
	}

	svid, err := rt.source.GetWITSVID()
	if err != nil {
		return nil, wrapErr(err)
	}

	proof, err := witwpt.Mint(svid, clientTargetURI(req))
	if err != nil {
		return nil, wrapErr(err)
	}

	// RoundTrip must not modify the request it is given.
	req = req.Clone(req.Context())
	req.Header.Set(HeaderWIT, svid.Marshal())
	req.Header.Set(headerAuthorization, AuthScheme+" "+proof)

	return rt.transport().RoundTrip(req)
}

func (rt *roundTripper) transport() http.RoundTripper {
	if rt.base != nil {
		return rt.base
	}
	return http.DefaultTransport
}

// clientTargetURI returns the proof's aud value for an outbound request: the
// RFC 9110 target URI without query or fragment, per wpt-02 §2. It is a trim
// rather than a reconstruction, since req.URL is already absolute here.
func clientTargetURI(req *http.Request) string {
	target := *req.URL
	target.RawQuery = ""
	target.Fragment = ""
	target.RawFragment = ""
	return target.String()
}

func wrapErr(err error) error {
	return fmt.Errorf("withttp: %w", err)
}

// Package withttp authenticates net/http requests with WIT-SVIDs, using the
// Workload Proof Token protocol from exp/witwpt.
//
// A client wraps its transport with NewRoundTripper, which attaches the
// credential and a freshly minted proof to every request. A server wraps its
// handler with Middleware, which verifies both, authorizes the peer, and places
// the verified credential in the request context.
//
// The WIT-SVID and its proof must travel over a server-authenticated TLS
// connection (draft-ietf-wimse-workload-creds-02 §9.5). That channel remains the
// caller's own: this package composes over a supplied transport rather than
// building one.
package withttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
)

const (
	// HeaderWIT carries the WIT-SVID's compact serialization, per
	// draft-ietf-wimse-workload-creds-02 §5.1.1. The credential MUST NOT be sent in
	// the Authorization header, which would imply bearer-token semantics.
	HeaderWIT = "Workload-Identity-Token"

	// AuthScheme is the HTTP authentication scheme carrying the Workload Proof
	// Token in the Authorization header, per draft-ietf-wimse-wpt-02 §2.
	AuthScheme = "WPT"
)

const (
	headerAuthorization = "Authorization"

	// A proof for a request carrying a Transaction Token must bind it with tth
	// (wpt-02 §2), which Mint and Verify do not support.
	headerTxnToken = "Txn-Token"
)

// ClientOption configures the client side of WIT authentication.
type ClientOption interface {
	configureClient(*clientConfig)
}

type clientConfig struct {
	trustedTransport bool
}

// WithTrustedTransport allows sending or accepting tokens over a plaintext hop.
// Use it only where another layer secures the channel, such as a sidecar that
// terminates TLS; misuse cannot be detected.
func WithTrustedTransport() interface {
	ClientOption
	ServerOption
} {
	return trustedTransportOption{}
}

type trustedTransportOption struct{}

func (trustedTransportOption) configureClient(c *clientConfig) { c.trustedTransport = true }
func (trustedTransportOption) configureServer(c *serverConfig) { c.trustedTransport = true }

// NewRoundTripper returns an http.RoundTripper that attaches the source's
// WIT-SVID and a freshly minted proof to every request, then delegates to base
// (http.DefaultTransport if nil). A redirect to another origin is sent without them,
// and a request carrying a Txn-Token is refused, since the proof cannot bind it.
func NewRoundTripper(source witsvid.Source, base http.RoundTripper,
	opts ...ClientOption) (http.RoundTripper, error) {
	if source == nil {
		return nil, wrapErr(errors.New("no WIT-SVID source provided"))
	}
	config := &clientConfig{}
	for _, opt := range opts {
		opt.configureClient(config)
	}
	return &roundTripper{source: source, base: base, config: *config}, nil
}

type roundTripper struct {
	source witsvid.Source
	base   http.RoundTripper
	config clientConfig
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Like net/http with Authorization, the credential does not follow a
	// redirect to another origin, which the caller never chose.
	if crossOriginRedirect(req) {
		req = req.Clone(req.Context())
		req.Header.Del(HeaderWIT)
		req.Header.Del(headerAuthorization)
		return rt.send(req)
	}

	header, err := rt.authenticate(req)
	if err != nil {
		// RoundTrip must close the body even when it fails.
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, wrapErr(err)
	}

	// RoundTrip must not modify the request it is given.
	req = req.Clone(req.Context())
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	return rt.send(req)
}

// send delegates req, recording it on the response when the base transport
// does not, so that crossOriginRedirect can trace the redirect chain.
func (rt *roundTripper) send(req *http.Request) (*http.Response, error) {
	resp, err := rt.transport().RoundTrip(req)
	if resp != nil && resp.Request == nil {
		resp.Request = req
	}
	return resp, err
}

// authenticate returns the headers carrying the WIT-SVID and a proof for req.
func (rt *roundTripper) authenticate(req *http.Request) (http.Header, error) {
	if req.URL.Scheme != "https" && !rt.config.trustedTransport {
		return nil, fmt.Errorf(
			"refusing to attach a WIT-SVID over %q; use https or assert WithTrustedTransport",
			req.URL.Scheme)
	}

	// The WPT occupies Authorization, so another credential cannot ride along
	// (wpt-02 §2.2). net/http sends URL userinfo as Basic credentials.
	if len(req.Header.Values(headerAuthorization)) > 0 || req.URL.User != nil {
		return nil, errors.New(
			"request already carries Authorization credentials, which the WPT replaces")
	}
	if len(req.Header.Values(headerTxnToken)) > 0 {
		return nil, errors.New("binding a Txn-Token to the proof is not supported")
	}

	svid, err := rt.source.GetWITSVID()
	if err != nil {
		return nil, err
	}
	proof, err := witwpt.Mint(svid, clientTargetURI(req))
	if err != nil {
		return nil, err
	}

	header := make(http.Header)
	header.Set(HeaderWIT, svid.Marshal())
	header.Set(headerAuthorization, AuthScheme+" "+proof)
	return header, nil
}

// CloseIdleConnections forwards to the base transport, which http.Client calls
// through this wrapper.
func (rt *roundTripper) CloseIdleConnections() {
	if closer, ok := rt.transport().(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (rt *roundTripper) transport() http.RoundTripper {
	if rt.base != nil {
		return rt.base
	}
	return http.DefaultTransport
}

// clientTargetURI returns the proof's aud value: the target URI without query or
// fragment (wpt-02 §2). req.Host, when set, is the authority the server sees.
func clientTargetURI(req *http.Request) string {
	target := *req.URL
	if req.Host != "" {
		target.Host = req.Host
	}
	target.RawQuery = ""
	target.ForceQuery = false
	target.Fragment = ""
	target.RawFragment = ""
	return target.String()
}

// crossOriginRedirect reports whether req is a redirect hop whose scheme or
// host differs from the initial request's, or whose chain cannot be traced.
// Hosts compare literally, so "host" and "host:443" differ, which fails safe.
func crossOriginRedirect(req *http.Request) bool {
	initial := req
	for initial.Response != nil {
		if initial.Response.Request == nil {
			return true
		}
		initial = initial.Response.Request
	}
	from, to := initial.URL, req.URL
	return !strings.EqualFold(from.Scheme, to.Scheme) || !strings.EqualFold(from.Host, to.Host)
}

func wrapErr(err error) error {
	return fmt.Errorf("withttp: %w", err)
}

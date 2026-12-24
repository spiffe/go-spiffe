package withttp_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/withttp"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoundTripperAttachesBothTokens(t *testing.T) {
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	request := httptest.NewRequest("GET", "https://server.example.org/v2/orders?page=2", nil)
	resp, err := rt.RoundTrip(request)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, base.got)

	t.Run("the WIT-SVID travels verbatim in its own header", func(t *testing.T) {
		assert.Equal(t, f.svid.Marshal(), base.got.Header.Get(withttp.HeaderWIT))
	})

	t.Run("the proof travels in Authorization with the WPT scheme", func(t *testing.T) {
		// wpt-02 §2. The WIT stays out of it: workload-creds-02 §5.1 says it "is not
		// intended for use in the Authorization header".
		assert.Len(t, base.got.Header.Values("Authorization"), 1)
		assert.True(t, strings.HasPrefix(base.got.Header.Get("Authorization"), "WPT "))
		assert.NotContains(t, base.got.Header.Get("Authorization"), f.svid.Marshal())
	})

	t.Run("the proof is bound to this credential and target", func(t *testing.T) {
		proof := proofFrom(t, base.got)

		tok, err := jwt.ParseSigned(proof, []jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)

		var claims map[string]any
		require.NoError(t, tok.Claims(f.cnfKey.Public(), &claims))

		assert.Equal(t, witwpt.WITHash(f.svid.Marshal()), claims["wth"])
		// aud is the target URI without query or fragment (wpt-02 §2).
		assert.Equal(t, "https://server.example.org/v2/orders", claims["aud"])
	})
}

func TestRoundTripperRefusesOtherAuthorizationCredentials(t *testing.T) {
	// The WPT occupies the Authorization header, so a request cannot also carry a
	// bearer or Basic credential (wpt-02 §2.2). Overwriting the caller's header
	// would drop it silently, so the request is refused instead.
	f := newFixture(t)

	tests := []struct {
		name    string
		request func() *http.Request
	}{
		{
			name: "existing Authorization header",
			request: func() *http.Request {
				r := httptest.NewRequest("GET", "https://server.example.org/v2/orders", nil)
				r.Header.Set("Authorization", "Bearer some-token")
				return r
			},
		},
		{
			name: "userinfo, which net/http would send as Basic credentials",
			request: func() *http.Request {
				return httptest.NewRequest("GET", "https://alice:s3cr3t@server.example.org/v2/orders", nil)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &capturingTransport{}
			rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

			resp, err := rt.RoundTrip(tt.request()) //nolint:bodyclose // no response on the error path

			require.ErrorContains(t, err, "Authorization")
			require.Nil(t, resp)
			assert.Nil(t, base.got, "the request must not reach the wire")
		})
	}
}

func TestRoundTripperDoesNotMutateTheCallersRequest(t *testing.T) {
	// http.RoundTripper's contract forbids modifying the request it is given.
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	request := httptest.NewRequest("GET", "https://server.example.org/v2/orders", nil)
	resp, err := rt.RoundTrip(request)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Empty(t, request.Header.Get(withttp.HeaderWIT),
		"the caller's request must be left untouched")
	assert.Empty(t, request.Header.Get("Authorization"))
	assert.NotSame(t, request, base.got, "a clone should be sent")
}

func TestRoundTripperMintsAFreshProofPerRequest(t *testing.T) {
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	proofs := make(map[string]struct{})
	for range 5 {
		request := httptest.NewRequest("GET", "https://server.example.org/v2/orders", nil)
		resp, err := rt.RoundTrip(request)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		proofs[proofFrom(t, base.got)] = struct{}{}
	}
	assert.Len(t, proofs, 5, "each request must carry its own proof")
}

func TestRoundTripperRequiresASecureChannel(t *testing.T) {
	f := newFixture(t)

	t.Run("plaintext is refused and nothing is sent", func(t *testing.T) {
		// workload-creds-02 §9.5 and wpt-02 §3.1.1 both require a server-authenticated
		// TLS connection.
		base := &capturingTransport{}
		rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

		request := httptest.NewRequest("GET", "http://server.example.org/v2/orders", nil)
		resp, err := rt.RoundTrip(request) //nolint:bodyclose // no response on the error path

		require.ErrorContains(t, err, "https")
		require.Nil(t, resp)
		assert.Nil(t, base.got, "the request must not reach the wire")
	})

	t.Run("WithTrustedTransport allows a plaintext hop", func(t *testing.T) {
		base := &capturingTransport{}
		rt := newRoundTripper(t, staticSource{svid: f.svid}, base,
			withttp.WithTrustedTransport())

		request := httptest.NewRequest("GET", "http://server.example.org/v2/orders", nil)
		resp, err := rt.RoundTrip(request)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.NotNil(t, base.got)
		assert.NotEmpty(t, base.got.Header.Get(withttp.HeaderWIT))
	})
}

func TestRoundTripperPropagatesSourceFailure(t *testing.T) {
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{err: errNoSVID}, base)

	request := httptest.NewRequest("GET", "https://server.example.org/v2/orders", nil)
	resp, err := rt.RoundTrip(request) //nolint:bodyclose // no response on the error path

	require.ErrorIs(t, err, errNoSVID)
	require.Nil(t, resp, "no response may be returned alongside an error")
	assert.Nil(t, base.got)
}

func TestRoundTripperOverRealTLS(t *testing.T) {
	// Composing over the caller's base transport is the point: the TLS channel
	// stays the existing machinery rather than something this package rebuilds.
	f := newFixture(t)

	var gotWIT string
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotWIT = r.Header.Get(withttp.HeaderWIT)
	}))
	defer server.Close()

	client := server.Client()
	client.Transport = newRoundTripper(t, staticSource{svid: f.svid}, client.Transport)

	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, f.svid.Marshal(), gotWIT)
}

func TestRoundTripperNilBaseUsesDefaultTransport(t *testing.T) {
	// A nil base means http.DefaultTransport. Proven by actually completing a
	// request through it rather than by inspecting a field.
	f := newFixture(t)

	var gotWIT string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotWIT = r.Header.Get(withttp.HeaderWIT)
	}))
	defer server.Close()

	// Plaintext, so the trusted-transport assertion is required here.
	rt := newRoundTripper(t, staticSource{svid: f.svid}, nil, withttp.WithTrustedTransport())

	request, err := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
	require.NoError(t, err)

	resp, err := rt.RoundTrip(request)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, f.svid.Marshal(), gotWIT)
}

func TestRoundTripperDropsAnEmptyQueryFromTheAudience(t *testing.T) {
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	resp, err := rt.RoundTrip(httptest.NewRequest("GET", "https://server.example.org/v2/orders?", nil))
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, "https://server.example.org/v2/orders", proofClaims(t, f, base.got)["aud"])
}

func TestRoundTripperRefusesATxnToken(t *testing.T) {
	// The proof would have to bind it with tth (wpt-02 §2), which Mint cannot do.
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	request := httptest.NewRequest("GET", "https://server.example.org/", nil)
	request.Header.Set("Txn-Token", "txn")
	_, err := rt.RoundTrip(request) //nolint:bodyclose // no response on the error path
	require.ErrorContains(t, err, "Txn-Token")
	assert.Nil(t, base.got)
}

func TestRoundTripperRedirectsWithoutATraceableChain(t *testing.T) {
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	t.Run("a hop whose previous response has no request is sent without tokens", func(t *testing.T) {
		request := httptest.NewRequest("GET", "https://other.example.org/", nil)
		request.Header.Set(withttp.HeaderWIT, "copied-by-http-client")
		request.Response = &http.Response{}
		resp, err := rt.RoundTrip(request)
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Empty(t, base.got.Header.Values(withttp.HeaderWIT))
		assert.Empty(t, base.got.Header.Values("Authorization"))
		assert.Equal(t, "copied-by-http-client", request.Header.Get(withttp.HeaderWIT),
			"the caller's request must not be modified")
	})

	t.Run("a response the base transport left without a request records one", func(t *testing.T) {
		rt := newRoundTripper(t, staticSource{svid: f.svid}, requestlessTransport{})
		request := httptest.NewRequest("GET", "https://server.example.org/", nil)
		resp, err := rt.RoundTrip(request)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.NotNil(t, resp.Request)
		assert.Equal(t, request.URL.String(), resp.Request.URL.String())
	})
}

func TestRoundTripperUsesTheRequestHostForTheAudience(t *testing.T) {
	// A client dialing an address but naming a virtual host must mint for the
	// authority the server sees.
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	request := httptest.NewRequest("GET", "https://192.0.2.10:8443/v2/orders", nil)
	request.Host = "api.example.org"
	resp, err := rt.RoundTrip(request)
	require.NoError(t, err)
	defer resp.Body.Close()

	claims := proofClaims(t, f, base.got)
	assert.Equal(t, "https://api.example.org/v2/orders", claims["aud"])
}

func TestRoundTripperClosesTheBodyWhenItFails(t *testing.T) {
	f := newFixture(t)
	noKey := *f.svid
	noKey.PrivateKey = nil

	tests := []struct {
		name   string
		source witsvid.Source
		url    string
	}{
		{"plaintext", staticSource{svid: f.svid}, "http://server.example.org/"},
		{"source failure", staticSource{err: errNoSVID}, "https://server.example.org/"},
		{"mint failure", staticSource{svid: &noKey}, "https://server.example.org/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &capturingTransport{}
			rt := newRoundTripper(t, tt.source, base)
			body := &closeRecorder{Reader: strings.NewReader("payload")}

			request := httptest.NewRequest("POST", tt.url, body)
			resp, err := rt.RoundTrip(request) //nolint:bodyclose // no response on the error path

			require.Error(t, err)
			require.Nil(t, resp)
			assert.True(t, body.closed, "RoundTrip must close the body on error")
			assert.Nil(t, base.got)
		})
	}
}

func TestRoundTripperDoesNotFollowRedirectsToAnotherOrigin(t *testing.T) {
	f := newFixture(t)

	var otherWIT, otherAuthorization string
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			// A second hop within the other origin must not count as same-origin.
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		otherWIT = r.Header.Get(withttp.HeaderWIT)
		otherAuthorization = r.Header.Get("Authorization")
	}))
	defer other.Close()

	var sameOriginWIT string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/elsewhere":
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		case "/elsewhere-twice":
			http.Redirect(w, r, other.URL+"/hop", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/landing", http.StatusFound)
		default:
			sameOriginWIT = r.Header.Get(withttp.HeaderWIT)
		}
	}))
	defer origin.Close()

	// httptest servers share one certificate, so this client trusts both.
	client := origin.Client()
	client.Transport = newRoundTripper(t, staticSource{svid: f.svid}, client.Transport)

	resp, err := client.Get(origin.URL + "/elsewhere")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Empty(t, otherWIT, "the credential must not follow a cross-origin redirect")
	assert.Empty(t, otherAuthorization)

	resp, err = client.Get(origin.URL + "/elsewhere-twice")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Empty(t, otherWIT, "nor a further redirect within that origin")
	assert.Empty(t, otherAuthorization)

	// http.Client copies the caller's headers to every hop, so a credential set
	// on the first request must still be removed on the way to another origin.
	request, err := http.NewRequest("GET", origin.URL+"/elsewhere", nil)
	require.NoError(t, err)
	request.Header.Set(withttp.HeaderWIT, "set-by-the-caller")
	resp, err = client.Do(request)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Empty(t, otherWIT, "nor a credential the caller set")

	resp, err = client.Get(origin.URL + "/here")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, f.svid.Marshal(), sameOriginWIT, "a same-origin redirect stays authenticated")
}

func TestRoundTripperRejectsInvalidArguments(t *testing.T) {
	_, err := withttp.NewRoundTripper(nil, nil)
	require.EqualError(t, err, "withttp: no WIT-SVID source provided")
}

func TestRoundTripperAcceptsARequestWithoutHeaders(t *testing.T) {
	f := newFixture(t)
	base := &capturingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	request := httptest.NewRequest("GET", "https://server.example.org/", nil)
	request.Header = nil
	resp, err := rt.RoundTrip(request)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.NotEmpty(t, base.got.Header.Get(withttp.HeaderWIT))
}

func TestRoundTripperForwardsCloseIdleConnections(t *testing.T) {
	f := newFixture(t)
	base := &idleClosingTransport{}
	rt := newRoundTripper(t, staticSource{svid: f.svid}, base)

	(&http.Client{Transport: rt}).CloseIdleConnections()
	assert.True(t, base.closed)
}

// proofClaims verifies the proof r carries under f's confirmation key and
// returns its claims.
func proofClaims(t *testing.T, f *fixture, r *http.Request) map[string]any {
	t.Helper()
	tok, err := jwt.ParseSigned(proofFrom(t, r), []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, tok.Claims(f.cnfKey.Public(), &claims))
	return claims
}

// requestlessTransport returns responses without Request set, as a cache may.
type requestlessTransport struct{}

func (requestlessTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

type idleClosingTransport struct {
	capturingTransport
	closed bool
}

func (c *idleClosingTransport) CloseIdleConnections() { c.closed = true }

// proofFrom returns the WPT carried in r's Authorization header.
func proofFrom(t *testing.T, r *http.Request) string {
	t.Helper()
	proof, ok := strings.CutPrefix(r.Header.Get("Authorization"), "WPT ")
	require.True(t, ok, "Authorization must use the WPT scheme")
	require.NotEmpty(t, proof)
	return proof
}

func newRoundTripper(t *testing.T, source witsvid.Source, base http.RoundTripper,
	opts ...withttp.ClientOption) http.RoundTripper {
	t.Helper()
	rt, err := withttp.NewRoundTripper(source, base, opts...)
	require.NoError(t, err)
	return rt
}

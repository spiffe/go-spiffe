package withttp_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/exp/withttp"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRoundTripperAttachesBothTokens(t *testing.T) {
	f := newFixture(t)
	base := &capturingTransport{}
	rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, base)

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
		// wpt-02 §2. The WIT stays out of it: workload-creds §5.1 says it "is not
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
			rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, base)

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
	rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, base)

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
	rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, base)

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
		// workload-creds §9.5 and wpt-02 §3.1.1 both require a server-authenticated
		// TLS connection.
		base := &capturingTransport{}
		rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, base)

		request := httptest.NewRequest("GET", "http://server.example.org/v2/orders", nil)
		resp, err := rt.RoundTrip(request) //nolint:bodyclose // no response on the error path

		require.ErrorContains(t, err, "https")
		require.Nil(t, resp)
		assert.Nil(t, base.got, "the request must not reach the wire")
	})

	t.Run("WithTrustedTransport allows a plaintext hop", func(t *testing.T) {
		base := &capturingTransport{}
		rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, base,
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
	rt := withttp.NewRoundTripper(staticSource{err: errNoSVID}, base)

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
	client.Transport = withttp.NewRoundTripper(staticSource{svid: f.svid}, client.Transport)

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
	rt := withttp.NewRoundTripper(staticSource{svid: f.svid}, nil, withttp.WithTrustedTransport())

	request, err := http.NewRequestWithContext(t.Context(), "GET", server.URL, nil)
	require.NoError(t, err)

	resp, err := rt.RoundTrip(request)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, f.svid.Marshal(), gotWIT)
}

// proofFrom returns the WPT carried in r's Authorization header.
func proofFrom(t *testing.T, r *http.Request) string {
	t.Helper()
	proof, ok := strings.CutPrefix(r.Header.Get("Authorization"), "WPT ")
	require.True(t, ok, "Authorization must use the WPT scheme")
	require.NotEmpty(t, proof)
	return proof
}

package witgrpc_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/exp/bundle/witbundle"
	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witgrpc"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/spiffe/go-spiffe/v2/internal/test"
	"github.com/spiffe/go-spiffe/v2/spiffegrpc/grpccredentials"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/examples/features/proto/echo"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const serverAuthority = "https://server.example.org:50051"

// echoService is the service path grpc-go puts in the audience it mints.
const echoService = "/grpc.examples.echo.Echo"

// echoServer answers with the authenticated peer's SPIFFE ID, so a test can see
// what reached the handler.
type echoServer struct {
	echo.UnimplementedEchoServer
}

func (echoServer) UnaryEcho(ctx context.Context, _ *echo.EchoRequest) (*echo.EchoResponse, error) {
	id, ok := witgrpc.PeerIDFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Internal, "no peer")
	}
	return &echo.EchoResponse{Message: id.String()}, nil
}

func (echoServer) BidirectionalStreamingEcho(
	stream echo.Echo_BidirectionalStreamingEchoServer) error {
	// Reads the ID from the stream's context, which is the piece that needs the
	// wrapped stream: grpc.ServerStream.Context() is fixed at stream creation.
	id, ok := witgrpc.PeerIDFromContext(stream.Context())
	if !ok {
		return status.Error(codes.Internal, "no peer")
	}
	for {
		if _, err := stream.Recv(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := stream.Send(&echo.EchoResponse{Message: id.String()}); err != nil {
			return err
		}
	}
}

// validProofClaims returns proof claims that should verify against f.
func (f *fixture) validProofClaims() map[string]any {
	return map[string]any{
		"aud": serverAuthority + echoService,
		"exp": jwt.NewNumericDate(time.Now().Add(witwpt.DefaultProofLifetime)),
		"jti": "jti-grpc-0001",
		"wth": witwpt.WITHash(f.svid.Marshal()),
	}
}

// startServer runs an echo server over a real loopback connection with the
// interceptors installed, and returns a client for it.
func startServer(t *testing.T, f *fixture, authorizer witwpt.Authorizer,
	opts ...witgrpc.ServerOption) echo.EchoClient {
	t.Helper()

	verifier := newVerifier(t, f.bundle)
	audience := expectedAudience(t)

	// The connection is plaintext loopback, so the channel check has to be
	// asserted away; the tokens are what is under test here.
	opts = append(opts, witgrpc.WithTrustedTransport())

	server := grpc.NewServer(
		grpc.UnaryInterceptor(unaryInterceptor(t, verifier, audience, authorizer, opts...)),
		grpc.StreamInterceptor(streamInterceptor(t, verifier, audience, authorizer, opts...)),
	)
	echo.RegisterEchoServer(server, echoServer{})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient(listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	return echo.NewEchoClient(conn)
}

// callWith invokes UnaryEcho carrying the given tokens as metadata.
func callWith(t *testing.T, client echo.EchoClient, witToken, proof string) (string, error) {
	t.Helper()

	md := metadata.MD{}
	if witToken != "" {
		md.Set(witgrpc.MetadataKeyWIT, witToken)
	}
	if proof != "" {
		md.Set("authorization", "WPT "+proof)
	}
	// :authority is what the audience would be derived from; the configured matcher
	// ignores it, and the proof's aud is what matters.
	ctx := metadata.NewOutgoingContext(t.Context(), md)

	resp, err := client.UnaryEcho(ctx, &echo.EchoRequest{Message: "hi"})
	if err != nil {
		return "", err
	}
	return resp.GetMessage(), nil
}

func TestUnaryInterceptorAcceptsAValidPair(t *testing.T) {
	f := newFixture(t)
	client := startServer(t, f, witwpt.AuthorizeAny())
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	got, err := callWith(t, client, f.svid.Marshal(), proof)
	require.NoError(t, err)
	assert.Equal(t, f.id.String(), got, "the verified identity must reach the handler")
}

func TestUnaryInterceptorAnswersUnauthenticated(t *testing.T) {
	// Unlike HTTP's uniform 403, gRPC keeps the conventional split: the code is
	// structural rather than diagnostic, and it matches grpc-go's own use of
	// Unauthenticated when per-RPC credentials fail its transport check.
	tests := []struct {
		name  string
		stage witwpt.Stage
		wit   func(*testing.T, *fixture) string
		proof func(*testing.T, *fixture) string
	}{
		{
			name:  "both tokens missing",
			stage: witwpt.StageWIT,
			wit:   func(*testing.T, *fixture) string { return "" },
			proof: func(*testing.T, *fixture) string { return "" },
		},
		{
			name:  "credential missing",
			stage: witwpt.StageWIT,
			wit:   func(*testing.T, *fixture) string { return "" },
		},
		{
			name:  "proof missing",
			stage: witwpt.StageProof,
			proof: func(*testing.T, *fixture) string { return "" },
		},
		{
			name:  "proof signed by an unrelated key",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *fixture) string {
				return makeWPT(t, test.NewEC256Key(t), f.validProofClaims())
			},
		},
		{
			name:  "proof bound to a different credential",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *fixture) string {
				claims := f.validProofClaims()
				claims["wth"] = witwpt.WITHash("some other token")
				return makeWPT(t, f.cnfKey, claims)
			},
		},
		{
			name:  "proof for another audience",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *fixture) string {
				claims := f.validProofClaims()
				claims["aud"] = "https://elsewhere.example.org:50051" + echoService
				return makeWPT(t, f.cnfKey, claims)
			},
		},
		{
			name:  "expired proof",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *fixture) string {
				claims := f.validProofClaims()
				claims["exp"] = jwt.NewNumericDate(time.Now().Add(-time.Hour))
				return makeWPT(t, f.cnfKey, claims)
			},
		},
		{
			name:  "expired credential",
			stage: witwpt.StageWIT,
			wit: func(t *testing.T, f *fixture) string {
				return makeWIT(t, f.authority, authorityKeyID, f.id, f.cnfKey.Public(),
					time.Now().Add(-time.Hour))
			},
		},
		{
			name:  "credential from an untrusted authority",
			stage: witwpt.StageWIT,
			wit: func(t *testing.T, f *fixture) string {
				return makeWIT(t, test.NewEC256Key(t), authorityKeyID, f.id,
					f.cnfKey.Public(), time.Now().Add(time.Hour))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)

			// The callback runs on the server's goroutine, so the error crosses
			// over a channel.
			handled := make(chan error, 1)
			client := startServer(t, f, witwpt.AuthorizeAny(),
				witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) {
					handled <- err
				}))

			witToken := f.svid.Marshal()
			if tt.wit != nil {
				witToken = tt.wit(t, f)
			}

			claims := f.validProofClaims()
			claims["wth"] = witwpt.WITHash(witToken)
			proof := makeWPT(t, f.cnfKey, claims)
			if tt.proof != nil {
				proof = tt.proof(t, f)
			}

			_, err := callWith(t, client, witToken, proof)

			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))

			var verr *witwpt.Error
			require.ErrorAs(t, receive(t, handled), &verr, "the operator's handler must receive the reason")
			assert.Equal(t, tt.stage, verr.Stage)
		})
	}
}

func TestUnaryInterceptorAnswersPermissionDeniedWhenAuthorizerRefuses(t *testing.T) {
	// The split is only possible because authorization runs as a distinguishable
	// step after verification, rather than inside it.
	f := newFixture(t)
	stranger := spiffeid.RequireFromString("spiffe://example.org/someone-else")

	client := startServer(t, f, witwpt.AuthorizeID(stranger))
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	_, err := callWith(t, client, f.svid.Marshal(), proof)

	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err),
		"a denied authorizer is not an authentication failure")
}

func TestInterceptorsRequireASecureChannel(t *testing.T) {
	f := newFixture(t)
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	// Same setup as startServer but WITHOUT the trusted-transport assertion, so
	// the plaintext loopback connection is refused.
	verifier := newVerifier(t, f.bundle)
	server := grpc.NewServer(grpc.UnaryInterceptor(unaryInterceptor(t,
		verifier, expectedAudience(t), witwpt.AuthorizeAny())))
	echo.RegisterEchoServer(server, echoServer{})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient(listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	_, err = callWith(t, echo.NewEchoClient(conn), f.svid.Marshal(), proof)
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestStreamInterceptorCarriesTheCredentialIntoTheStreamContext(t *testing.T) {
	f := newFixture(t)
	client := startServer(t, f, witwpt.AuthorizeAny())
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	md := metadata.MD{}
	md.Set(witgrpc.MetadataKeyWIT, f.svid.Marshal())
	md.Set("authorization", "WPT "+proof)
	ctx := metadata.NewOutgoingContext(t.Context(), md)

	stream, err := client.BidirectionalStreamingEcho(ctx)
	require.NoError(t, err)

	require.NoError(t, stream.Send(&echo.EchoRequest{Message: "hi"}))
	resp, err := stream.Recv()
	require.NoError(t, err)
	assert.Equal(t, f.id.String(), resp.GetMessage())
	require.NoError(t, stream.CloseSend())
}

func TestStreamInterceptorRejectsAtStreamOpen(t *testing.T) {
	f := newFixture(t)
	client := startServer(t, f, witwpt.AuthorizeAny())

	md := metadata.MD{}
	md.Set(witgrpc.MetadataKeyWIT, f.svid.Marshal())
	// No proof.
	ctx := metadata.NewOutgoingContext(t.Context(), md)

	stream, err := client.BidirectionalStreamingEcho(ctx)
	require.NoError(t, err, "the error surfaces on first use, not at construction")

	_, err = stream.Recv()
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestInterceptorStripsTheTokensBeforeTheHandler(t *testing.T) {
	// As on the HTTP side: a handler that forwards incoming metadata onward would
	// otherwise replay the credential and a live proof by accident.
	f := newFixture(t)

	var sawTokens bool
	interceptor := unaryInterceptor(t, newVerifier(t, f.bundle),
		expectedAudience(t), witwpt.AuthorizeAny(),
		witgrpc.WithTrustedTransport())

	md := metadata.MD{}
	md.Set(witgrpc.MetadataKeyWIT, f.svid.Marshal())
	md.Set("authorization", "WPT "+makeWPT(t, f.cnfKey, f.validProofClaims()))
	ctx := metadata.NewIncomingContext(t.Context(), md)

	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: echoService + "/UnaryEcho"},
		func(handlerCtx context.Context, _ any) (any, error) {
			inbound, _ := metadata.FromIncomingContext(handlerCtx)
			sawTokens = len(inbound.Get(witgrpc.MetadataKeyWIT)) > 0 ||
				len(inbound.Get("authorization")) > 0
			_, ok := witgrpc.PeerSVIDFromContext(handlerCtx)
			require.True(t, ok, "the verified credential must still be available")
			return nil, nil
		})

	require.NoError(t, err)
	assert.False(t, sawTokens, "the raw tokens must not reach the handler")
}

func TestInterceptorAnswersUnavailableWhenTheReplayCacheFails(t *testing.T) {
	f := newFixture(t)
	verifier := newVerifier(t, f.bundle,
		witwpt.WithReplayCache(failingCache{err: errors.New("connection refused")}))
	interceptor := unaryInterceptor(t, verifier, expectedAudience(t),
		witwpt.AuthorizeAny(), witgrpc.WithTrustedTransport())

	md := metadata.MD{}
	md.Set(witgrpc.MetadataKeyWIT, f.svid.Marshal())
	md.Set("authorization", "WPT "+makeWPT(t, f.cnfKey, f.validProofClaims()))
	ctx := metadata.NewIncomingContext(t.Context(), md)

	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: echoService + "/UnaryEcho"},
		func(context.Context, any) (any, error) {
			t.Error("handler must not run")
			return nil, nil
		})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestInterceptorRequiresExactlyOneOfEachToken(t *testing.T) {
	// wpt-02 §2 requires exactly one Authorization field. Taking element [0] and
	// ignoring extras diverges from an intermediary that joins repeated values.
	f := newFixture(t)
	client := startServer(t, f, witwpt.AuthorizeAny())
	valid := makeWPT(t, f.cnfKey, f.validProofClaims())

	tests := []struct {
		name   string
		wits   []string
		proofs []string
	}{
		{
			name:   "two authorization values, the first valid",
			wits:   []string{f.svid.Marshal()},
			proofs: []string{"WPT " + valid, "Bearer second-value"},
		},
		{
			name:   "two credentials, the first valid",
			wits:   []string{f.svid.Marshal(), "second-value"},
			proofs: []string{"WPT " + valid},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md := metadata.MD{}
			md.Set(witgrpc.MetadataKeyWIT, tt.wits...)
			md.Set("authorization", tt.proofs...)
			ctx := metadata.NewOutgoingContext(t.Context(), md)

			_, err := client.UnaryEcho(ctx, &echo.EchoRequest{Message: "hi"})
			require.Error(t, err, "a duplicated token must be rejected")
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}
}

func TestInterceptorReadsTheWPTScheme(t *testing.T) {
	f := newFixture(t)
	client := startServer(t, f, witwpt.AuthorizeAny())
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	call := func(authorization string) error {
		md := metadata.Pairs(witgrpc.MetadataKeyWIT, f.svid.Marshal(), "authorization", authorization)
		_, err := client.UnaryEcho(metadata.NewOutgoingContext(t.Context(), md),
			&echo.EchoRequest{Message: "hi"})
		return err
	}

	t.Run("the scheme name is case-insensitive", func(t *testing.T) {
		// RFC 9110 §11.1.
		require.NoError(t, call("wpt "+proof))
	})

	t.Run("another scheme is rejected", func(t *testing.T) {
		assert.Equal(t, codes.Unauthenticated, status.Code(call("Bearer "+proof)))
	})

	t.Run("a WPT scheme without a token is rejected", func(t *testing.T) {
		assert.Equal(t, codes.Unauthenticated, status.Code(call("WPT ")))
	})
}

func TestInterceptorRejectsAChannelThatIsNotPrivate(t *testing.T) {
	// The whole point of the server-side check is that it cannot rely on the peer
	// having run its own gate, so a transport reporting a low security level must
	// be refused even though grpc-go's own CheckSecurityLevel helper fails open.
	f := newFixture(t)
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	verifier := newVerifier(t, f.bundle)
	interceptor := unaryInterceptor(t, verifier,
		expectedAudience(t), witwpt.AuthorizeAny())

	md := metadata.MD{}
	md.Set(witgrpc.MetadataKeyWIT, f.svid.Marshal())
	md.Set("authorization", "WPT "+proof)
	ctx := metadata.NewIncomingContext(t.Context(), md)

	for _, tt := range []struct {
		name     string
		authInfo credentials.AuthInfo
	}{
		{name: "no auth info at all", authInfo: nil},
		{name: "reports NoSecurity", authInfo: fakeAuthInfo{level: credentials.NoSecurity}},
		{name: "reports IntegrityOnly", authInfo: fakeAuthInfo{level: credentials.IntegrityOnly}},
		{
			name: "hides its security level behind the AuthInfo interface",
			// The shape spiffegrpc/grpccredentials used to produce: a wrapper that
			// embeds the interface, so GetCommonAuthInfo is not promoted and
			// grpc-go's helper silently passes it.
			authInfo: opaqueAuthInfo{AuthInfo: fakeAuthInfo{level: credentials.NoSecurity}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			peerCtx := peer.NewContext(ctx, &peer.Peer{AuthInfo: tt.authInfo})
			_, err := interceptor(peerCtx, nil,
				&grpc.UnaryServerInfo{FullMethod: echoService + "/UnaryEcho"},
				func(context.Context, any) (any, error) {
					t.Error("the handler must not run")
					return nil, nil
				})
			require.Error(t, err)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}
}

func TestInterceptorAcceptsAPrivateChannel(t *testing.T) {
	f := newFixture(t)
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())

	interceptor := unaryInterceptor(t, newVerifier(t, f.bundle),
		expectedAudience(t), witwpt.AuthorizeAny())

	md := metadata.MD{}
	md.Set(witgrpc.MetadataKeyWIT, f.svid.Marshal())
	md.Set("authorization", "WPT "+proof)
	ctx := peer.NewContext(metadata.NewIncomingContext(t.Context(), md),
		&peer.Peer{AuthInfo: fakeAuthInfo{level: credentials.PrivacyAndIntegrity}})

	var reached bool
	_, err := interceptor(ctx, nil,
		&grpc.UnaryServerInfo{FullMethod: echoService + "/UnaryEcho"},
		func(context.Context, any) (any, error) {
			reached = true
			return nil, nil
		})
	require.NoError(t, err)
	assert.True(t, reached)
}

// fakeAuthInfo reports a security level through CommonAuthInfo, the way a
// well-behaved TransportCredentials implementation does.
type fakeAuthInfo struct {
	level credentials.SecurityLevel
}

func (fakeAuthInfo) AuthType() string { return "fake" }

func (f fakeAuthInfo) GetCommonAuthInfo() credentials.CommonAuthInfo {
	return credentials.CommonAuthInfo{SecurityLevel: f.level}
}

// opaqueAuthInfo embeds the AuthInfo interface, so GetCommonAuthInfo is hidden
// even when the wrapped value has it.
type opaqueAuthInfo struct {
	credentials.AuthInfo
}

func TestPeerFromContextWithoutInterceptor(t *testing.T) {
	_, ok := witgrpc.PeerSVIDFromContext(t.Context())
	assert.False(t, ok)

	_, ok = witgrpc.PeerIDFromContext(t.Context())
	assert.False(t, ok)
}

func TestInterceptorRejectsAReplayedProof(t *testing.T) {
	f := newFixture(t)
	interceptor := unaryInterceptor(t,
		newVerifier(t, f.bundle, witwpt.WithReplayCache(witwpt.NewMemoryReplayCache())),
		expectedAudience(t), witwpt.AuthorizeAny(), witgrpc.WithTrustedTransport())
	ctx := incoming(t, f, makeWPT(t, f.cnfKey, f.validProofClaims()))

	_, err := interceptor(ctx, nil, unaryInfo, okHandler)
	require.NoError(t, err)
	_, err = interceptor(ctx, nil, unaryInfo, okHandler)
	assert.Equal(t, codes.Unauthenticated, status.Code(err), "a replay is not a cache outage")
}

func TestInterceptorDoesNotReportACanceledCall(t *testing.T) {
	f := newFixture(t)
	handled := make(chan error, 1)
	interceptor := unaryInterceptor(t,
		newVerifier(t, f.bundle, witwpt.WithReplayCache(ctxCache{})),
		expectedAudience(t), witwpt.AuthorizeAny(), witgrpc.WithTrustedTransport(),
		witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) { handled <- err }))

	ctx, cancel := context.WithCancel(incoming(t, f, makeWPT(t, f.cnfKey, f.validProofClaims())))
	cancel()
	_, err := interceptor(ctx, nil, unaryInfo, okHandler)

	assert.Equal(t, codes.Canceled, status.Code(err))
	assert.Empty(t, handled, "a caller giving up is not a rejection")
}

func TestInterceptorReportsARefusalTheCallerThenCanceled(t *testing.T) {
	// Canceling must not hide a genuine rejection from the operator.
	f := newFixture(t)
	handled := make(chan error, 1)
	stranger := spiffeid.RequireFromString("spiffe://example.org/someone-else")
	interceptor := unaryInterceptor(t, newVerifier(t, f.bundle), expectedAudience(t),
		witwpt.AuthorizeID(stranger), witgrpc.WithTrustedTransport(),
		witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) { handled <- err }))

	ctx, cancel := context.WithCancel(incoming(t, f, makeWPT(t, f.cnfKey, f.validProofClaims())))
	cancel()
	_, err := interceptor(ctx, nil, unaryInfo, okHandler)

	assert.Equal(t, codes.Canceled, status.Code(err))
	assert.ErrorContains(t, receive(t, handled), "is not authorized")
}

func TestInterceptorReportsACacheCanceledByItself(t *testing.T) {
	// A cache whose own context ends, while the client waits, is an outage.
	f := newFixture(t)
	handled := make(chan error, 1)
	interceptor := unaryInterceptor(t,
		newVerifier(t, f.bundle, witwpt.WithReplayCache(failingCache{err: context.Canceled})),
		expectedAudience(t), witwpt.AuthorizeAny(), witgrpc.WithTrustedTransport(),
		witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) { handled <- err }))

	_, err := interceptor(incoming(t, f, makeWPT(t, f.cnfKey, f.validProofClaims())), nil, unaryInfo, okHandler)

	assert.Equal(t, codes.Unavailable, status.Code(err))
	assert.Error(t, receive(t, handled), "the operator must see the cache failure")
}

func TestInterceptorRefusesATxnToken(t *testing.T) {
	// wpt-02 §2 requires tth when a Txn-Token travels with the request, and the
	// verifier refuses proofs carrying tth, so the call is refused outright.
	f := newFixture(t)
	handled := make(chan error, 1)
	interceptor := unaryInterceptor(t, newVerifier(t, f.bundle), expectedAudience(t),
		witwpt.AuthorizeAny(), witgrpc.WithTrustedTransport(),
		witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) { handled <- err }))

	ctx := incoming(t, f, makeWPT(t, f.cnfKey, f.validProofClaims()))
	md, _ := metadata.FromIncomingContext(ctx)
	md = md.Copy()
	md.Set("txn-token", "txn")
	_, err := interceptor(metadata.NewIncomingContext(ctx, md), nil, unaryInfo, okHandler)

	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	var verr *witwpt.Error
	require.ErrorAs(t, receive(t, handled), &verr)
	assert.Equal(t, witwpt.StageProof, verr.Stage)
}

func TestInterceptorReportsAnExpiredDeadline(t *testing.T) {
	f := newFixture(t)
	handled := make(chan error, 1)
	interceptor := unaryInterceptor(t,
		newVerifier(t, f.bundle, witwpt.WithReplayCache(ctxCache{})),
		expectedAudience(t), witwpt.AuthorizeAny(), witgrpc.WithTrustedTransport(),
		witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) { handled <- err }))

	ctx, cancel := context.WithDeadline(incoming(t, f, makeWPT(t, f.cnfKey, f.validProofClaims())),
		time.Now().Add(-time.Second))
	defer cancel()
	_, err := interceptor(ctx, nil, unaryInfo, okHandler)

	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	var verr *witwpt.Error
	require.ErrorAs(t, receive(t, handled), &verr, "a slow cache must reach the handler")
	assert.Equal(t, witwpt.StageReplayCache, verr.Stage)
}

func TestStreamInterceptorRejections(t *testing.T) {
	f := newFixture(t)
	proof := makeWPT(t, f.cnfKey, f.validProofClaims())
	stranger := spiffeid.RequireFromString("spiffe://example.org/someone-else")

	for _, tt := range []struct {
		name       string
		verifier   *witwpt.Verifier
		authorizer witwpt.Authorizer
		authInfo   credentials.AuthInfo
		code       codes.Code
		check      func(*testing.T, error)
	}{
		{
			name:       "authorizer refusal",
			verifier:   newVerifier(t, f.bundle),
			authorizer: witwpt.AuthorizeID(stranger),
			authInfo:   fakeAuthInfo{level: credentials.PrivacyAndIntegrity},
			code:       codes.PermissionDenied,
			check: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, "is not authorized")
				var verr *witwpt.Error
				assert.False(t, errors.As(err, &verr), "an authorizer refusal has no stage")
			},
		},
		{
			name:       "channel not private",
			verifier:   newVerifier(t, f.bundle),
			authorizer: witwpt.AuthorizeAny(),
			authInfo:   fakeAuthInfo{level: credentials.NoSecurity},
			code:       codes.Unauthenticated,
			check: func(t *testing.T, err error) {
				assert.ErrorIs(t, err, witgrpc.ErrInsecureTransport)
			},
		},
		{
			name: "replay cache failure",
			verifier: newVerifier(t, f.bundle,
				witwpt.WithReplayCache(failingCache{err: errors.New("connection refused")})),
			authorizer: witwpt.AuthorizeAny(),
			authInfo:   fakeAuthInfo{level: credentials.PrivacyAndIntegrity},
			code:       codes.Unavailable,
			check: func(t *testing.T, err error) {
				var verr *witwpt.Error
				require.ErrorAs(t, err, &verr)
				assert.Equal(t, witwpt.StageReplayCache, verr.Stage)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handled := make(chan error, 1)
			interceptor := streamInterceptor(t, tt.verifier, expectedAudience(t), tt.authorizer,
				witgrpc.WithErrorHandler(func(_ context.Context, _ string, err error) { handled <- err }))

			ctx := peer.NewContext(incoming(t, f, proof), &peer.Peer{AuthInfo: tt.authInfo})
			err := interceptor(nil, fakeStream{ctx: ctx},
				&grpc.StreamServerInfo{FullMethod: echoService + "/BidirectionalStreamingEcho"},
				func(any, grpc.ServerStream) error {
					t.Error("the handler must not run")
					return nil
				})

			assert.Equal(t, tt.code, status.Code(err))
			tt.check(t, receive(t, handled))
		})
	}
}

func TestInterceptorsRejectInvalidArguments(t *testing.T) {
	f := newFixture(t)
	verifier := newVerifier(t, f.bundle)
	audience := expectedAudience(t)
	allowAll := witwpt.AuthorizeAny()

	for _, tt := range []struct {
		name       string
		verifier   *witwpt.Verifier
		audience   witwpt.AudienceMatcher
		authorizer witwpt.Authorizer
		err        string
	}{
		{"nil verifier", nil, audience, allowAll, "witgrpc: no verifier provided"},
		{"nil audience", verifier, nil, allowAll, "witgrpc: no audience matcher provided"},
		{"nil authorizer", verifier, audience, nil, "witgrpc: no authorizer provided"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := witgrpc.ServerInterceptors(tt.verifier, tt.audience, tt.authorizer)
			require.EqualError(t, err, tt.err)
		})
	}
}

// TestEndToEnd is the one place the client and server halves meet: SPIFFE TLS,
// the audience grpc-go mints, and a configured audience, with no trusted-transport
// assertion on either side.
func TestEndToEnd(t *testing.T) {
	f := newFixture(t)
	ca := test.NewCA(t, f.id.TrustDomain())
	serverID := spiffeid.RequireFromPath(f.id.TrustDomain(), "/server")
	serverSVID := ca.CreateX509SVID(serverID)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	audience, err := witwpt.AcceptAudience("https://" + listener.Addr().String())
	require.NoError(t, err)

	verifier := newVerifier(t, f.bundle, witwpt.WithReplayCache(witwpt.NewMemoryReplayCache()))
	server := grpc.NewServer(
		grpc.Creds(grpccredentials.TLSServerCredentials(serverSVID)),
		grpc.UnaryInterceptor(unaryInterceptor(t, verifier, audience,
			witwpt.AuthorizeMemberOf(f.id.TrustDomain()))),
	)
	echo.RegisterEchoServer(server, echoServer{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient(listener.Addr().String(),
		grpc.WithTransportCredentials(grpccredentials.TLSClientCredentials(ca.X509Bundle(),
			tlsconfig.AuthorizeID(serverID))),
		grpc.WithPerRPCCredentials(newPerRPCCredentials(t, staticSource{svid: f.svid})))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	client := echo.NewEchoClient(conn)

	resp, err := client.UnaryEcho(t.Context(), &echo.EchoRequest{Message: "hi"})
	require.NoError(t, err, "a client-minted proof must satisfy the server's verifier")
	assert.Equal(t, f.id.String(), resp.GetMessage())

	// A second call must also succeed: each carries its own jti.
	resp2, err := client.UnaryEcho(t.Context(), &echo.EchoRequest{Message: "again"})
	require.NoError(t, err)
	assert.Equal(t, f.id.String(), resp2.GetMessage())

	// grpc-go hands the call's outgoing metadata to GetRequestMetadata.
	ctx := metadata.AppendToOutgoingContext(t.Context(), "txn-token", "txn")
	_, err = client.UnaryEcho(ctx, &echo.EchoRequest{Message: "txn"})
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorContains(t, err, "Txn-Token")
}

var _ witsvid.Source = staticSource{}

func expectedAudience(t *testing.T) witwpt.AudienceMatcher {
	t.Helper()
	audience, err := witwpt.AcceptAudience(serverAuthority)
	require.NoError(t, err)
	return audience
}

func unaryInterceptor(t *testing.T, verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, opts ...witgrpc.ServerOption) grpc.UnaryServerInterceptor {
	t.Helper()
	unary, _, err := witgrpc.ServerInterceptors(verifier, audience, authorizer, opts...)
	require.NoError(t, err)
	return unary
}

func streamInterceptor(t *testing.T, verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, opts ...witgrpc.ServerOption) grpc.StreamServerInterceptor {
	t.Helper()
	_, stream, err := witgrpc.ServerInterceptors(verifier, audience, authorizer, opts...)
	require.NoError(t, err)
	return stream
}

// ctxCache fails the way a network-backed cache does once its context ends.
type ctxCache struct{}

func (ctxCache) CheckAndRecord(ctx context.Context, _ spiffeid.ID, _ string, _ time.Time) error {
	return ctx.Err()
}

type fakeStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s fakeStream) Context() context.Context { return s.ctx }

var unaryInfo = &grpc.UnaryServerInfo{FullMethod: echoService + "/UnaryEcho"}

func okHandler(context.Context, any) (any, error) { return nil, nil }

// incoming returns a server-side context carrying f's credential and proof.
func incoming(t *testing.T, f *fixture, proof string) context.Context {
	md := metadata.Pairs(witgrpc.MetadataKeyWIT, f.svid.Marshal(), "authorization", "WPT "+proof)
	return metadata.NewIncomingContext(t.Context(), md)
}

// receive returns the error the server's handler sent, failing rather than
// hanging if none arrives.
func receive(t *testing.T, handled <-chan error) error {
	t.Helper()
	select {
	case err := <-handled:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the error handler was not called")
		return nil
	}
}

type failingCache struct{ err error }

func (c failingCache) CheckAndRecord(context.Context, spiffeid.ID, string, time.Time) error {
	return c.err
}

func newVerifier(t *testing.T, bundles witbundle.Source,
	opts ...witwpt.VerifyOption) *witwpt.Verifier {
	t.Helper()
	verifier, err := witwpt.NewVerifier(bundles, opts...)
	require.NoError(t, err)
	return verifier
}

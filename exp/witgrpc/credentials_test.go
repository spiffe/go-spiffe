package witgrpc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witgrpc"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// grpcAudience is what grpc-go's createAudience hands to GetRequestMetadata.
const grpcAudience = "https://server.example.org:50051" + echoService

func TestPerRPCCredentialsCarriesBothTokens(t *testing.T) {
	f := newFixture(t)
	creds := newPerRPCCredentials(t, staticSource{svid: f.svid})

	md, err := creds.GetRequestMetadata(privateCall(t), grpcAudience)
	require.NoError(t, err)

	t.Run("keys are lowercase, mirroring the HTTP header names", func(t *testing.T) {
		// grpc-go lowercases keys on the way out regardless; using lowercase
		// here keeps what we return identical to what goes on the wire.
		assert.ElementsMatch(t, []string{"workload-identity-token", "authorization"}, keys(md))
		assert.Equal(t, "workload-identity-token", witgrpc.MetadataKeyWIT)
	})

	t.Run("the proof uses the WPT authentication scheme", func(t *testing.T) {
		assert.True(t, strings.HasPrefix(md["authorization"], "WPT "))
	})

	t.Run("the credential travels verbatim", func(t *testing.T) {
		assert.Equal(t, f.svid.Marshal(), md[witgrpc.MetadataKeyWIT])
	})

	t.Run("the proof is bound to this credential and to grpc-go's audience", func(t *testing.T) {
		tok, err := jwt.ParseSigned(proofFrom(t, md),
			[]jose.SignatureAlgorithm{jose.ES256})
		require.NoError(t, err)

		var claims map[string]any
		require.NoError(t, tok.Claims(f.cnfKey.Public(), &claims))

		assert.Equal(t, witwpt.WITHash(f.svid.Marshal()), claims["wth"])
		// Minted against uri[0] directly: grpc-go already computed it, so there
		// is no bespoke target derivation on the client.
		assert.Equal(t, grpcAudience, claims["aud"])
	})
}

func TestPerRPCCredentialsMintsAFreshProofPerCall(t *testing.T) {
	f := newFixture(t)
	creds := newPerRPCCredentials(t, staticSource{svid: f.svid})

	proofs := make(map[string]struct{})
	for range 5 {
		md, err := creds.GetRequestMetadata(privateCall(t), grpcAudience)
		require.NoError(t, err)
		proofs[proofFrom(t, md)] = struct{}{}
	}
	assert.Len(t, proofs, 5, "each call must carry its own proof")
}

func TestPerRPCCredentialsRequireTransportSecurity(t *testing.T) {
	f := newFixture(t)

	t.Run("true by default", func(t *testing.T) {
		creds := newPerRPCCredentials(t, staticSource{svid: f.svid})
		assert.True(t, creds.RequireTransportSecurity())
	})

	t.Run("false when the operator asserts a trusted transport", func(t *testing.T) {
		creds := newPerRPCCredentials(t, staticSource{svid: f.svid},
			witgrpc.WithTrustedTransport())
		assert.False(t, creds.RequireTransportSecurity())
	})
}

func TestPerRPCCredentialsRejectsMissingAudience(t *testing.T) {
	f := newFixture(t)
	creds := newPerRPCCredentials(t, staticSource{svid: f.svid})

	// grpc-go always supplies one, but a hand-rolled caller might not, and
	// minting a proof with no audience would produce an unscoped credential.
	_, err := creds.GetRequestMetadata(privateCall(t))
	assert.Equal(t, codes.Internal, status.Code(err))
	require.ErrorContains(t, err, "audience")
}

func TestPerRPCCredentialsReportFailuresAsRetryable(t *testing.T) {
	// Without a status, grpc-go would report these as Unauthenticated or
	// Internal, which a client does not retry.
	f := newFixture(t)
	expired := *f.svid
	expired.Expiry = time.Now().Add(-time.Minute)

	for _, tt := range []struct {
		name   string
		source witsvid.Source
	}{
		{name: "source failure", source: staticSource{err: errNoSVID}},
		{name: "expired WIT-SVID", source: staticSource{svid: &expired}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newPerRPCCredentials(t, tt.source).GetRequestMetadata(privateCall(t), grpcAudience)
			assert.Equal(t, codes.Unavailable, status.Code(err))
		})
	}

	_, err := newPerRPCCredentials(t, staticSource{err: errNoSVID}).
		GetRequestMetadata(privateCall(t), grpcAudience)
	assert.ErrorContains(t, err, errNoSVID.Error())
}

func TestPerRPCCredentialsRequireAPrivateConnection(t *testing.T) {
	// grpc-go's own check passes a connection that reports no security level, so
	// the credentials check before minting anything.
	f := newFixture(t)
	source := &countingSource{svid: f.svid}
	creds := newPerRPCCredentials(t, source)

	for _, tt := range []struct {
		name string
		ctx  context.Context
	}{
		{name: "no request info", ctx: t.Context()},
		{name: "no auth info", ctx: callOver(t, nil)},
		{name: "no reported security level", ctx: callOver(t, opaqueAuthInfo{})},
		{
			name: "invalid security level",
			ctx:  callOver(t, fakeAuthInfo{level: credentials.InvalidSecurityLevel}),
		},
		{name: "integrity only", ctx: callOver(t, fakeAuthInfo{level: credentials.IntegrityOnly})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := creds.GetRequestMetadata(tt.ctx, grpcAudience)
			assert.Equal(t, codes.Unauthenticated, status.Code(err))
		})
	}
	assert.Zero(t, source.calls, "no token may be fetched for a connection that is not private")

	t.Run("WithTrustedTransport skips the check", func(t *testing.T) {
		trusted := newPerRPCCredentials(t, staticSource{svid: f.svid}, witgrpc.WithTrustedTransport())
		_, err := trusted.GetRequestMetadata(callOver(t, nil), grpcAudience)
		require.NoError(t, err)
	})
}

func TestPerRPCCredentialsRefuseATxnToken(t *testing.T) {
	f := newFixture(t)
	source := &countingSource{svid: f.svid}
	creds := newPerRPCCredentials(t, source)

	ctx := metadata.AppendToOutgoingContext(privateCall(t), "txn-token", "txn")
	_, err := creds.GetRequestMetadata(ctx, grpcAudience)
	require.ErrorContains(t, err, "Txn-Token")
	assert.Zero(t, source.calls, "nothing is minted")
}

func TestNewPerRPCCredentialsRejectsANilSource(t *testing.T) {
	_, err := witgrpc.NewPerRPCCredentials(nil)
	require.EqualError(t, err, "witgrpc: no WIT-SVID source provided")
}

func newPerRPCCredentials(t *testing.T, source witsvid.Source,
	opts ...witgrpc.ClientOption) credentials.PerRPCCredentials {
	t.Helper()
	creds, err := witgrpc.NewPerRPCCredentials(source, opts...)
	require.NoError(t, err)
	return creds
}

// privateCall returns the context grpc-go hands GetRequestMetadata on a
// connection reporting PrivacyAndIntegrity.
func privateCall(t *testing.T) context.Context {
	return callOver(t, fakeAuthInfo{level: credentials.PrivacyAndIntegrity})
}

func callOver(t *testing.T, authInfo credentials.AuthInfo) context.Context {
	return credentials.NewContextWithRequestInfo(t.Context(),
		credentials.RequestInfo{AuthInfo: authInfo})
}

type countingSource struct {
	svid  *witsvid.SVID
	calls int
}

func (s *countingSource) GetWITSVID() (*witsvid.SVID, error) {
	s.calls++
	return s.svid, nil
}

func (s *countingSource) GetWITSVIDForID(spiffeid.ID) (*witsvid.SVID, error) {
	return s.GetWITSVID()
}

// proofFrom returns the WPT carried in md's authorization value.
func proofFrom(t *testing.T, md map[string]string) string {
	t.Helper()
	proof, ok := strings.CutPrefix(md["authorization"], "WPT ")
	require.True(t, ok, "authorization must use the WPT scheme")
	require.NotEmpty(t, proof)
	return proof
}

func keys(md map[string]string) []string {
	out := make([]string, 0, len(md))
	for key := range md {
		out = append(out, key)
	}
	return out
}

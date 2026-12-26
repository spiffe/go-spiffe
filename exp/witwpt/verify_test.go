package witwpt_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/exp/bundle/witbundle"
	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/spiffe/go-spiffe/v2/internal/test"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const verifyAudience = "https://server.example.org/v2/orders"

func TestVerifyAcceptsAValidPair(t *testing.T) {
	f := newVerifyFixture(t)
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())

	svid, err := witwpt.Verify(t.Context(), f.witToken, proof, f.bundle,
		serverAudience(t))
	require.NoError(t, err)
	require.NotNil(t, svid)

	assert.Equal(t, f.id, svid.ID, "the identity comes from the WIT-SVID's sub claim")
	assert.Equal(t, f.witToken, svid.Marshal())
	assert.Contains(t, svid.Claims, "cnf")
}

// TestMintVerifyRoundTrip keeps the algorithms Verify accepts in step with the
// confirmation keys witsvid accepts and Mint signs with.
func TestMintVerifyRoundTrip(t *testing.T) {
	ecKey := func(curve elliptic.Curve) func(*testing.T) crypto.Signer {
		return func(t *testing.T) crypto.Signer {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			return key
		}
	}
	rsaKey := func(t *testing.T) crypto.Signer {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return key
	}
	mldsaKey := func(params string) func(*testing.T) crypto.Signer {
		return func(t *testing.T) crypto.Signer { return test.NewMLDSAKey(t, params) }
	}

	tests := []struct {
		alg jose.SignatureAlgorithm
		key func(*testing.T) crypto.Signer
	}{
		{jose.ES256, ecKey(elliptic.P256())},
		{jose.ES384, ecKey(elliptic.P384())},
		{jose.ES512, ecKey(elliptic.P521())},
		{jose.RS256, rsaKey},
		{jose.RS384, rsaKey},
		{jose.RS512, rsaKey},
		{jose.PS256, rsaKey},
		{jose.PS384, rsaKey},
		{jose.PS512, rsaKey},
		{jose.MLDSA44, mldsaKey("ML-DSA-44")},
		{jose.MLDSA65, mldsaKey("ML-DSA-65")},
		{jose.MLDSA87, mldsaKey("ML-DSA-87")},
	}

	for _, tt := range tests {
		t.Run(string(tt.alg), func(t *testing.T) {
			f := newVerifyFixture(t)
			key := tt.key(t)
			witToken := makeWIT(t, f.authority, "authority-1", f.id, key.Public(), tt.alg,
				time.Now().Add(time.Hour))
			svid, err := witsvid.ParseAndValidate(witToken, f.bundle)
			require.NoError(t, err)
			svid.PrivateKey = key

			proof, err := witwpt.Mint(svid, verifyAudience)
			require.NoError(t, err)

			got, err := witwpt.Verify(t.Context(), witToken, proof, f.bundle, serverAudience(t))
			require.NoError(t, err)
			assert.Equal(t, f.id, got.ID)
		})
	}
}

func TestVerifyRejections(t *testing.T) {
	tests := []struct {
		name  string
		stage witwpt.Stage
		// proof builds the proof token; wit optionally overrides the WIT token.
		proof   func(*testing.T, *verifyFixture) string
		wit     func(*testing.T, *verifyFixture) string
		errPart string
	}{
		{
			name:    "proof is missing",
			stage:   witwpt.StageProof,
			proof:   func(*testing.T, *verifyFixture) string { return "" },
			errPart: "no proof token",
		},
		{
			name:    "proof is malformed",
			stage:   witwpt.StageProof,
			proof:   func(*testing.T, *verifyFixture) string { return "not.a.jwt" },
			errPart: "unable to parse",
		},
		{
			name:  "proof signed by a key other than cnf.jwk",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				unrelated := test.NewEC256Key(t)
				return makeWPT(t, unrelated, jose.ES256, "wpt+jwt", f.validProofClaims())
			},
			errPart: "proof signature verification failed",
		},
		{
			name:  "proof alg does not match cnf.jwk.alg",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				key := test.NewEC256Key(t)
				return makeWPT(t, key, jose.ES256, "wpt+jwt", f.validProofClaims())
			},
			wit: func(t *testing.T, f *verifyFixture) string {
				// Declare a different alg in cnf.jwk so alg equality fails first.
				return makeWIT(t, f.authority, "authority-1", f.id, f.cnfKey.Public(),
					jose.ES512, time.Now().Add(time.Hour))
			},
			errPart: "unable to parse proof token as ES512, the WIT-SVID's cnf.jwk alg",
		},
		{
			name:  "proof signed with a different algorithm than cnf.jwk.alg",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				// An ES384-signed proof, not just a relabeled header.
				key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				require.NoError(t, err)
				return makeWPT(t, key, jose.ES384, "wpt+jwt", f.validProofClaims())
			},
			errPart: "unable to parse proof token as ES256, the WIT-SVID's cnf.jwk alg",
		},
		{
			name:  "WIT kid names an authority the bundle does not hold",
			stage: witwpt.StageWIT,
			wit: func(t *testing.T, f *verifyFixture) string {
				return makeWIT(t, f.authority, "rotated-away", f.id, f.cnfKey.Public(),
					jose.ES256, time.Now().Add(time.Hour))
			},
			errPart: "no WIT authority",
		},
		{
			name:  "proof binds an OAuth access token via ath",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				// ath is not enforced here, so accepting it would make the
				// binding look enforced.
				claims := f.validProofClaims()
				claims["ath"] = "Zm9vYmFy"
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "token binding",
		},
		{
			name:  "proof binds a Txn-Token via tth",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["tth"] = "Zm9vYmFy"
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "token binding",
		},
		{
			name:  "proof carries oth entries this verifier does not understand",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				// wpt-02 §2: "If the oth claim contains entries that are not
				// understood by the recipient, the WPT MUST be rejected."
				claims := f.validProofClaims()
				claims["oth"] = map[string]any{"x-vendor-assertion": "Zm9vYmFy"}
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "token binding",
		},
		{
			name:  "proof typ is not wpt+jwt",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				return makeWPT(t, f.cnfKey, jose.ES256, "jwt", f.validProofClaims())
			},
			errPart: "wpt+jwt",
		},
		{
			name:  "proof is bound to a different WIT",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				other := makeWIT(t, f.authority, "authority-1", f.id, f.cnfKey.Public(),
					jose.ES256, time.Now().Add(2*time.Hour))
				claims := f.validProofClaims()
				claims["wth"] = witwpt.WITHash(other)
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "wth",
		},
		{
			name:  "proof is missing wth",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				delete(claims, "wth")
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "wth",
		},
		{
			name:  "proof is for another target",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["aud"] = "https://elsewhere.example.org/v2/orders"
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "not accepted here",
		},
		{
			name:  "proof has expired",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["exp"] = jwt.NewNumericDate(time.Now().Add(-time.Hour))
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "expired",
		},
		{
			name:  "proof exp is implausibly distant",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["exp"] = jwt.NewNumericDate(time.Now().Add(7 * 24 * time.Hour))
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "too far in the future",
		},
		{
			name:  "proof is missing exp",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				delete(claims, "exp")
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "exp",
		},
		{
			name:  "proof is missing jti",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				delete(claims, "jti")
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "jti",
		},
		{
			name:  "proof uses alg none",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				return unsignedWPT(t, f.validProofClaims())
			},
			errPart: "unable to parse proof token",
		},
		{
			name:  "proof is HMAC-signed with the cnf public key as the secret",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				secret, err := jose.JSONWebKey{Key: f.cnfKey.Public()}.MarshalJSON()
				require.NoError(t, err)
				signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: secret},
					(&jose.SignerOptions{}).WithType("wpt+jwt"))
				require.NoError(t, err)
				token, err := jwt.Signed(signer).Claims(f.validProofClaims()).Serialize()
				require.NoError(t, err)
				return token
			},
			errPart: "unable to parse proof token",
		},
		{
			name:  "proof nbf is in the future",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["nbf"] = jwt.NewNumericDate(time.Now().Add(time.Minute))
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "proof is not yet valid",
		},
		{
			name:  "proof iat is in the future",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["iat"] = jwt.NewNumericDate(time.Now().Add(time.Minute))
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "proof was issued in the future",
		},
		{
			name:  "proof exp is just past the maximum lifetime plus leeway",
			stage: witwpt.StageProof,
			proof: func(t *testing.T, f *verifyFixture) string {
				claims := f.validProofClaims()
				claims["exp"] = jwt.NewNumericDate(time.Now().
					Add(witwpt.DefaultMaxLifetime + witwpt.DefaultLeeway + 5*time.Second))
				return makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)
			},
			errPart: "too far in the future",
		},
		{
			name:    "WIT is missing",
			stage:   witwpt.StageWIT,
			wit:     func(*testing.T, *verifyFixture) string { return "" },
			errPart: "no WIT-SVID token",
		},
		{
			name:    "WIT is malformed",
			stage:   witwpt.StageWIT,
			wit:     func(*testing.T, *verifyFixture) string { return "not.a.jwt" },
			errPart: "witsvid",
		},
		{
			name:  "WIT has expired",
			stage: witwpt.StageWIT,
			wit: func(t *testing.T, f *verifyFixture) string {
				return makeWIT(t, f.authority, "authority-1", f.id, f.cnfKey.Public(),
					jose.ES256, time.Now().Add(-time.Hour))
			},
			errPart: "expired",
		},
		{
			name:  "WIT signed by an authority not in the bundle",
			stage: witwpt.StageWIT,
			wit: func(t *testing.T, f *verifyFixture) string {
				imposter := test.NewEC256Key(t)
				return makeWIT(t, imposter, "authority-1", f.id, f.cnfKey.Public(),
					jose.ES256, time.Now().Add(time.Hour))
			},
			errPart: "signature verification failed",
		},
		{
			name:  "WIT from an unfederated trust domain",
			stage: witwpt.StageWIT,
			wit: func(t *testing.T, f *verifyFixture) string {
				otherTD := spiffeid.RequireTrustDomainFromString("other.org")
				return makeWIT(t, f.authority, "authority-1",
					spiffeid.RequireFromPath(otherTD, "/client"), f.cnfKey.Public(),
					jose.ES256, time.Now().Add(time.Hour))
			},
			errPart: "no WIT bundle found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newVerifyFixture(t)

			witToken := f.witToken
			if tt.wit != nil {
				witToken = tt.wit(t, f)
			}

			// Rebuild valid proof claims against whichever WIT is being sent, so
			// only the property under test is wrong.
			proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", map[string]any{
				"aud": verifyAudience,
				"exp": jwt.NewNumericDate(time.Now().Add(witwpt.DefaultProofLifetime)),
				"jti": "jti-fixture-0001",
				"wth": witwpt.WITHash(witToken),
			})
			if tt.proof != nil {
				proof = tt.proof(t, f)
			}

			svid, err := witwpt.Verify(t.Context(), witToken, proof, f.bundle,
				serverAudience(t))

			require.Error(t, err)
			assert.Nil(t, svid)
			assert.ErrorContains(t, err, tt.errPart)

			var verr *witwpt.Error
			require.ErrorAs(t, err, &verr, "failures must carry a machine-readable stage")
			assert.Equal(t, tt.stage, verr.Stage)
		})
	}
}

func TestVerifyValidatesTheWITBeforeTheProof(t *testing.T) {
	// With both tokens broken, the WIT failure is reported (wpt-02 ordering).
	f := newVerifyFixture(t)

	expiredWIT := makeWIT(t, f.authority, "authority-1", f.id, f.cnfKey.Public(),
		jose.ES256, time.Now().Add(-time.Hour))
	garbageProof := "not.a.jwt"

	_, err := witwpt.Verify(t.Context(), expiredWIT, garbageProof, f.bundle,
		serverAudience(t))

	var verr *witwpt.Error
	require.ErrorAs(t, err, &verr)
	assert.Equal(t, witwpt.StageWIT, verr.Stage)
}

func TestVerifyReplayCache(t *testing.T) {
	f := newVerifyFixture(t)
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())
	audience := serverAudience(t)

	t.Run("without a cache a proof may be presented twice", func(t *testing.T) {
		verifier := mustNewVerifier(t, f.bundle)
		_, err := verifier.Verify(t.Context(), f.witToken, proof, audience)
		require.NoError(t, err)
		_, err = verifier.Verify(t.Context(), f.witToken, proof, audience)
		require.NoError(t, err, "replay protection is opt-in")
	})

	t.Run("with a cache the second presentation is rejected", func(t *testing.T) {
		verifier := mustNewVerifier(t, f.bundle,
			witwpt.WithReplayCache(witwpt.NewMemoryReplayCache()))

		_, err := verifier.Verify(t.Context(), f.witToken, proof, audience)
		require.NoError(t, err)

		_, err = verifier.Verify(t.Context(), f.witToken, proof, audience)
		require.Error(t, err)

		var verr *witwpt.Error
		require.ErrorAs(t, err, &verr)
		assert.Equal(t, witwpt.StageReplay, verr.Stage)
	})

	t.Run("a proof still inside the leeway window cannot be replayed", func(t *testing.T) {
		// The record must last while the proof is acceptable: exp plus leeway.
		verifier := mustNewVerifier(t, f.bundle, witwpt.WithLeeway(time.Minute),
			witwpt.WithReplayCache(witwpt.NewMemoryReplayCache()))

		claims := f.validProofClaims()
		claims["exp"] = jwt.NewNumericDate(time.Now().Add(-30 * time.Second))
		expiring := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)

		_, err := verifier.Verify(t.Context(), f.witToken, expiring, audience)
		require.NoError(t, err, "precondition: leeway still accepts this proof")

		_, err = verifier.Verify(t.Context(), f.witToken, expiring, audience)
		require.Error(t, err, "the replay must be rejected")

		var verr *witwpt.Error
		require.ErrorAs(t, err, &verr)
		assert.Equal(t, witwpt.StageReplay, verr.Stage)
	})
}

func TestVerifyRejectedProofDoesNotConsumeItsJTI(t *testing.T) {
	f := newVerifyFixture(t)
	verifier := mustNewVerifier(t, f.bundle,
		witwpt.WithReplayCache(witwpt.NewMemoryReplayCache()))

	wrongTarget := f.validProofClaims()
	wrongTarget["aud"] = "https://elsewhere.example.org"
	_, err := verifier.Verify(t.Context(), f.witToken,
		makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", wrongTarget), serverAudience(t))
	require.ErrorContains(t, err, "not accepted here")

	_, err = verifier.Verify(t.Context(), f.witToken,
		makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims()), serverAudience(t))
	require.NoError(t, err)
}

func TestVerifyReplayCacheFailureHasItsOwnStage(t *testing.T) {
	f := newVerifyFixture(t)
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())
	outage := errors.New("connection refused")
	verifier := mustNewVerifier(t, f.bundle, witwpt.WithReplayCache(failingCache{err: outage}))

	_, err := verifier.Verify(t.Context(), f.witToken, proof, serverAudience(t))

	var verr *witwpt.Error
	require.ErrorAs(t, err, &verr)
	assert.Equal(t, witwpt.StageReplayCache, verr.Stage)
	assert.ErrorIs(t, err, outage)
}

func TestVerifyReplayCacheFailureAfterCancellation(t *testing.T) {
	f := newVerifyFixture(t)
	verifier := mustNewVerifier(t, f.bundle, witwpt.WithReplayCache(ctxCache{}))

	verify := func(ctx context.Context) error {
		proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())
		_, err := verifier.Verify(ctx, f.witToken, proof, serverAudience(t))
		return err
	}

	t.Run("canceled is not a cache outage", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := verify(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, errConnClosed, "the cache's own error is kept")
		var verr *witwpt.Error
		assert.False(t, errors.As(err, &verr), "a caller giving up is not a verification stage")
	})

	t.Run("a replay is still a replay", func(t *testing.T) {
		replayVerifier := mustNewVerifier(t, f.bundle,
			witwpt.WithReplayCache(failingCache{err: witwpt.ErrReplayed}))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())
		_, err := replayVerifier.Verify(ctx, f.witToken, proof, serverAudience(t))
		var verr *witwpt.Error
		require.ErrorAs(t, err, &verr)
		assert.Equal(t, witwpt.StageReplay, verr.Stage)
	})

	t.Run("nor is an expired deadline", func(t *testing.T) {
		// The caller sets it, for instance through gRPC's grpc-timeout.
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		err := verify(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, err, errConnClosed)
		var verr *witwpt.Error
		assert.False(t, errors.As(err, &verr))
	})
}

func TestVerifyReplayCacheWrappedReplayIsAReplay(t *testing.T) {
	f := newVerifyFixture(t)
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())
	cache := failingCache{err: fmt.Errorf("redis: %w", witwpt.ErrReplayed)}
	verifier := mustNewVerifier(t, f.bundle, witwpt.WithReplayCache(cache))

	_, err := verifier.Verify(t.Context(), f.witToken, proof, serverAudience(t))

	var verr *witwpt.Error
	require.ErrorAs(t, err, &verr)
	assert.Equal(t, witwpt.StageReplay, verr.Stage)
}

func TestNewVerifierRejectsInvalidValues(t *testing.T) {
	f := newVerifyFixture(t)

	_, err := witwpt.NewVerifier(nil)
	require.EqualError(t, err, "witwpt: no bundle source provided")

	_, err = witwpt.NewVerifier(f.bundle, witwpt.WithReplayCache(nil))
	require.EqualError(t, err, "witwpt: replay cache must not be nil")

	_, err = witwpt.NewVerifier(f.bundle, witwpt.WithLeeway(-time.Second))
	require.EqualError(t, err, "witwpt: leeway must not be negative, got -1s")

	_, err = witwpt.NewVerifier(f.bundle, witwpt.WithMaxProofLifetime(0))
	require.EqualError(t, err, "witwpt: max proof lifetime must be positive, got 0s")

	_, err = witwpt.NewVerifier(f.bundle, witwpt.WithLeeway(0))
	require.NoError(t, err)

	_, err = witwpt.Verify(t.Context(), f.witToken, "proof", nil, serverAudience(t))
	require.EqualError(t, err, "witwpt: no bundle source provided")
}

func TestVerifyWithMaxProofLifetime(t *testing.T) {
	f := newVerifyFixture(t)
	audience := serverAudience(t)

	claims := f.validProofClaims()
	claims["exp"] = jwt.NewNumericDate(time.Now().Add(30 * time.Minute))
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)

	t.Run("rejected under the default maximum", func(t *testing.T) {
		_, err := mustNewVerifier(t, f.bundle).Verify(t.Context(), f.witToken, proof, audience)
		require.ErrorContains(t, err, "too far in the future")
	})

	t.Run("accepted when the operator raises the maximum", func(t *testing.T) {
		verifier := mustNewVerifier(t, f.bundle, witwpt.WithMaxProofLifetime(time.Hour))
		_, err := verifier.Verify(t.Context(), f.witToken, proof, audience)
		require.NoError(t, err)
	})
}

func TestVerifyWithLeeway(t *testing.T) {
	f := newVerifyFixture(t)
	audience := serverAudience(t)

	// Expired by 30s: inside a 60s leeway, outside the 10s default.
	claims := f.validProofClaims()
	claims["exp"] = jwt.NewNumericDate(time.Now().Add(-30 * time.Second))
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)

	t.Run("rejected under the default leeway", func(t *testing.T) {
		_, err := mustNewVerifier(t, f.bundle).Verify(t.Context(), f.witToken, proof, audience)
		require.ErrorContains(t, err, "expired")
	})

	t.Run("accepted when the operator widens the leeway", func(t *testing.T) {
		verifier := mustNewVerifier(t, f.bundle, witwpt.WithLeeway(60*time.Second))
		_, err := verifier.Verify(t.Context(), f.witToken, proof, audience)
		require.NoError(t, err)
	})
}

func TestVerifyRejectsMissingAudienceBeforeMatching(t *testing.T) {
	f := newVerifyFixture(t)
	acceptAll := func(string) error { return nil }

	for name, aud := range map[string]any{
		"missing": nil,
		"empty":   "",
		"array":   []string{"https://server.example.org"},
	} {
		t.Run(name, func(t *testing.T) {
			claims := f.validProofClaims()
			if aud == nil {
				delete(claims, "aud")
			} else {
				claims["aud"] = aud
			}
			proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", claims)

			_, err := witwpt.Verify(t.Context(), f.witToken, proof, f.bundle, acceptAll)
			require.ErrorContains(t, err, "aud claim must be a non-empty string")
		})
	}
}

func TestVerifyRequiresAnAudienceMatcher(t *testing.T) {
	f := newVerifyFixture(t)
	proof := makeWPT(t, f.cnfKey, jose.ES256, "wpt+jwt", f.validProofClaims())

	// A nil matcher must fail closed rather than accept any audience.
	_, err := witwpt.Verify(t.Context(), f.witToken, proof, f.bundle, nil)
	require.EqualError(t, err, "witwpt: no audience matcher provided")

	// A caller bug, not a peer failure, so it is not counted under a Stage.
	var verr *witwpt.Error
	assert.False(t, errors.As(err, &verr))
}

var errConnClosed = errors.New("connection closed")

// ctxCache fails once its context ends, with an error that does not wrap ctx.Err(),
// as many network clients do.
type ctxCache struct{}

func (ctxCache) CheckAndRecord(ctx context.Context, _ spiffeid.ID, _ string, _ time.Time) error {
	if ctx.Err() != nil {
		return errConnClosed
	}
	return nil
}

type failingCache struct{ err error }

func (c failingCache) CheckAndRecord(context.Context, spiffeid.ID, string, time.Time) error {
	return c.err
}

// makeWIT builds a WIT-SVID signed by authority, declaring cnfPub as the
// confirmation key with the given alg.
func makeWIT(t *testing.T, authority *ecdsa.PrivateKey, kid string, id spiffeid.ID,
	cnfPub crypto.PublicKey, cnfAlg jose.SignatureAlgorithm, exp time.Time) string {
	t.Helper()

	cnfJWK := jose.JSONWebKey{Key: cnfPub, KeyID: "cnf-1", Algorithm: string(cnfAlg)}
	cnfBytes, err := cnfJWK.MarshalJSON()
	require.NoError(t, err)
	var cnfMap map[string]any
	require.NoError(t, json.Unmarshal(cnfBytes, &cnfMap))

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: authority, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("wit+jwt"),
	)
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(map[string]any{
		"sub": id.String(),
		"exp": jwt.NewNumericDate(exp),
		"iat": jwt.NewNumericDate(time.Now()),
		"cnf": map[string]any{"jwk": cnfMap},
	}).Serialize()
	require.NoError(t, err)
	return token
}

// makeWPT builds a proof token with full control over its alg, typ, and claims,
// so each verification rule can be violated in isolation.
func makeWPT(t *testing.T, key crypto.Signer, alg jose.SignatureAlgorithm, typ string,
	claims map[string]any) string {
	t.Helper()

	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)

	token, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

// unsignedWPT builds an alg "none" proof, which go-jose refuses to sign.
func unsignedWPT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "none", "typ": "wpt+jwt"})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	return enc(header) + "." + enc(payload) + "."
}

func serverAudience(t *testing.T) witwpt.AudienceMatcher {
	t.Helper()
	matcher, err := witwpt.AcceptAudience("https://server.example.org")
	require.NoError(t, err)
	return matcher
}

func newVerifyFixture(t *testing.T) *verifyFixture {
	t.Helper()

	td := spiffeid.RequireTrustDomainFromString("example.org")
	id := spiffeid.RequireFromPath(td, "/client")
	authority := test.NewEC256Key(t)
	cnfKey := test.NewEC256Key(t)
	const kid = "authority-1"

	bundle := witbundle.New(td)
	require.NoError(t, bundle.AddWITAuthority(kid, authority.Public()))

	witToken := makeWIT(t, authority, kid, id, cnfKey.Public(), jose.ES256,
		time.Now().Add(time.Hour))

	return &verifyFixture{
		bundle:    bundle,
		witToken:  witToken,
		cnfKey:    cnfKey,
		authority: authority,
		id:        id,
		td:        td,
	}
}

type verifyFixture struct {
	bundle    *witbundle.Bundle
	witToken  string
	cnfKey    *ecdsa.PrivateKey
	authority *ecdsa.PrivateKey
	id        spiffeid.ID
	td        spiffeid.TrustDomain
}

// validProofClaims returns the claims of a proof that should verify.
func (f *verifyFixture) validProofClaims() map[string]any {
	return map[string]any{
		"aud": verifyAudience,
		"exp": jwt.NewNumericDate(time.Now().Add(witwpt.DefaultProofLifetime)),
		"jti": "jti-fixture-0001",
		"wth": witwpt.WITHash(f.witToken),
	}
}

func mustNewVerifier(t *testing.T, bundles witbundle.Source, opts ...witwpt.VerifyOption) *witwpt.Verifier {
	t.Helper()
	verifier, err := witwpt.NewVerifier(bundles, opts...)
	require.NoError(t, err)
	return verifier
}

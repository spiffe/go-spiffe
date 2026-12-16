// Package witwpt implements the Workload Proof Token (WPT) proof-of-possession
// protocol for WIT-SVIDs.
//
// The implementation lives in
// [github.com/spiffe/go-spiffe/lite/exp/witwpt].
// This package re-exports it so that existing importers of
// github.com/spiffe/go-spiffe/v2 continue to work unchanged. See that
// package for full documentation.
package witwpt

import lite "github.com/spiffe/go-spiffe/lite/exp/witwpt"

// Type aliases. These must be aliases rather than definitions so that values
// cross the module boundary and interface satisfaction is preserved.
type (
	// AudienceMatcher decides whether a WPT's aud claim is acceptable for this request. It is called with the aud claim as it appeared in the proof.
	AudienceMatcher = lite.AudienceMatcher

	// Error is a verification failure tagged with the Stage that rejected it.
	Error = lite.Error

	// MintOption configures Mint.
	MintOption = lite.MintOption

	// ReplayCache records seen proofs so one cannot be presented twice within its lifetime. Records are keyed on the SPIFFE ID and the WPT's jti.
	ReplayCache = lite.ReplayCache

	// Stage identifies which step of verification rejected a request, so a rejection can be counted and not only logged.
	Stage = lite.Stage

	// Verifier validates a WIT-SVID and its proof of possession. It is safe for concurrent use.
	Verifier = lite.Verifier

	// VerifyOption configures a Verifier.
	VerifyOption = lite.VerifyOption
)

const (
	// DefaultLeeway is the clock-skew tolerance for a proof's exp and nbf.
	DefaultLeeway = lite.DefaultLeeway

	// DefaultMaxLifetime is the furthest-future exp a verifier accepts.
	DefaultMaxLifetime = lite.DefaultMaxLifetime

	// DefaultProofLifetime is how far ahead a minted proof's exp is set.
	DefaultProofLifetime = lite.DefaultProofLifetime

	// MaxProofLifetime is the longest lifetime Mint accepts.
	MaxProofLifetime = lite.MaxProofLifetime

	// StageWIT covers validating the WIT-SVID against the trust bundle.
	StageWIT = lite.StageWIT

	// StageProof covers verifying the WPT and its binding to the WIT-SVID and target.
	StageProof = lite.StageProof

	// StageReplay covers a proof whose jti has already been recorded.
	StageReplay = lite.StageReplay

	// StageReplayCache covers a ReplayCache that failed to check or record a proof.
	StageReplayCache = lite.StageReplayCache
)

var (
	// AcceptAudience returns an AudienceMatcher accepting any of values. Both sides are reduced to lowercase scheme://authority without a default port, so a proof is bound to a host, not a route.
	AcceptAudience = lite.AcceptAudience

	// AcceptTargetURI is AcceptAudience that also requires the path to match, so a proof is bound to one route.
	AcceptTargetURI = lite.AcceptTargetURI

	// ErrReplayed is returned by a ReplayCache for a proof it has already recorded.
	ErrReplayed = lite.ErrReplayed

	// Mint returns a Workload Proof Token, in JWS compact serialization, proving possession of svid's confirmation key, bound to svid and scoped to audience.
	Mint = lite.Mint

	// NewMemoryReplayCache returns an in-process ReplayCache that reclaims expired records on write, so it needs no Close.
	NewMemoryReplayCache = lite.NewMemoryReplayCache

	// NewVerifier returns a Verifier validating WIT-SVIDs against bundles. It fails if bundles is nil or an option holds an invalid value.
	NewVerifier = lite.NewVerifier

	// Verify authenticates a peer using a verifier with default settings.
	Verify = lite.Verify

	// WITHash returns the wth claim for a WIT-SVID token.
	WITHash = lite.WITHash

	// WithLeeway sets the clock-skew tolerance applied to a proof's exp, nbf, and iat, overriding DefaultLeeway.
	WithLeeway = lite.WithLeeway

	// WithMaxProofLifetime sets how far into the future a proof's exp may sit, overriding DefaultMaxLifetime.
	WithMaxProofLifetime = lite.WithMaxProofLifetime

	// WithProofLifetime overrides DefaultProofLifetime for the minted proof's exp.
	WithProofLifetime = lite.WithProofLifetime

	// WithReplayCache rejects a proof whose jti was already recorded for the same identity.
	WithReplayCache = lite.WithReplayCache
)

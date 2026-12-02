package jwtsvid

import (
	"context"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Params are JWT-SVID parameters used when fetching a new JWT-SVID.
type Params struct {
	Audience       string
	ExtraAudiences []string
	Subject        spiffeid.ID

	// Hint, when set, selects the JWT-SVID whose hint matches it. The
	// Workload API request has no hint field, so the selection happens on
	// the client, over the JWT-SVIDs returned for the audience. If Subject
	// is also set, the Workload API returns only the JWT-SVID for that
	// SPIFFE ID and the hint is checked against it. Fetching fails when no
	// JWT-SVID matches the hint.
	//
	// Source implementations are expected to honor the hint or fail, so
	// that a caller never gets a different identity than the one it asked
	// for.
	Hint string
}

// Source represents a source of JWT-SVIDs.
type Source interface {
	// FetchJWTSVID fetches a JWT-SVID from the source with the given
	// parameters.
	FetchJWTSVID(ctx context.Context, params Params) (*SVID, error)
}

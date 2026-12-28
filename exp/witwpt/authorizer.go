package witwpt

import (
	"errors"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Authorizer decides whether a verified peer may proceed. It receives the whole
// WIT-SVID so it can read issuer-supplied claims.
type Authorizer func(svid *witsvid.SVID) error

// AuthorizeAny allows any authenticated peer.
func AuthorizeAny() Authorizer {
	return AdaptMatcher(spiffeid.MatchAny())
}

// AuthorizeID allows a specific SPIFFE ID.
func AuthorizeID(allowed spiffeid.ID) Authorizer {
	return AdaptMatcher(spiffeid.MatchID(allowed))
}

// AuthorizeIDPrefix allows any SPIFFE ID with the given ID prefix. A matching
// ID must be in the same trust domain and have either the same path as the
// prefix or a path with the prefix on a segment boundary. If the prefix has no
// path, no ID is authorized.
func AuthorizeIDPrefix(prefix spiffeid.ID) Authorizer {
	return AdaptMatcher(spiffeid.MatchIDPrefix(prefix))
}

// AuthorizeOneOf allows any SPIFFE ID in the given list of IDs.
func AuthorizeOneOf(allowed ...spiffeid.ID) Authorizer {
	return AdaptMatcher(spiffeid.MatchOneOf(allowed...))
}

// AuthorizeMemberOf allows any SPIFFE ID in the given trust domain.
func AuthorizeMemberOf(allowed spiffeid.TrustDomain) Authorizer {
	return AdaptMatcher(spiffeid.MatchMemberOf(allowed))
}

// AdaptMatcher adapts any spiffeid.Matcher for use as an Authorizer which only
// authorizes the SPIFFE ID but otherwise ignores the credential.
func AdaptMatcher(matcher spiffeid.Matcher) Authorizer {
	return Authorizer(func(svid *witsvid.SVID) error {
		if svid == nil {
			return wrapErr(errors.New("no WIT-SVID to authorize"))
		}
		if matcher == nil {
			return wrapErr(errors.New("no matcher to authorize with"))
		}
		return matcher(svid.ID)
	})
}

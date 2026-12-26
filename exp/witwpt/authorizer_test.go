package witwpt_test

import (
	"testing"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/stretchr/testify/require"
)

func TestAuthorizers(t *testing.T) {
	var (
		exampleTD = spiffeid.RequireTrustDomainFromString("example.org")
		otherTD   = spiffeid.RequireTrustDomainFromString("other.org")
		client    = spiffeid.RequireFromPath(exampleTD, "/client")
		server    = spiffeid.RequireFromPath(exampleTD, "/server")
		stranger  = spiffeid.RequireFromPath(otherTD, "/client")
	)

	tests := []struct {
		name       string
		authorizer witwpt.Authorizer
		id         spiffeid.ID
		err        string
	}{
		{name: "any allows anyone", authorizer: witwpt.AuthorizeAny(), id: stranger},
		{name: "id allows the match", authorizer: witwpt.AuthorizeID(client), id: client},
		{
			name:       "id rejects another id",
			authorizer: witwpt.AuthorizeID(client),
			id:         server,
			err:        `unexpected ID "spiffe://example.org/server"`,
		},
		{
			name:       "id prefix allows an id under the prefix",
			authorizer: witwpt.AuthorizeIDPrefix(spiffeid.RequireFromPath(exampleTD, "/ns")),
			id:         spiffeid.RequireFromPath(exampleTD, "/ns/client"),
		},
		{
			name:       "id prefix rejects an id outside the prefix",
			authorizer: witwpt.AuthorizeIDPrefix(spiffeid.RequireFromPath(exampleTD, "/ns")),
			id:         server,
			err:        `unexpected ID "spiffe://example.org/server"`,
		},
		{
			name:       "one of allows a listed id",
			authorizer: witwpt.AuthorizeOneOf(client, server),
			id:         server,
		},
		{
			name:       "one of rejects an unlisted id",
			authorizer: witwpt.AuthorizeOneOf(client, server),
			id:         stranger,
			err:        `unexpected ID "spiffe://other.org/client"`,
		},
		{
			name:       "member of allows the trust domain",
			authorizer: witwpt.AuthorizeMemberOf(exampleTD),
			id:         client,
		},
		{
			name:       "member of rejects another trust domain",
			authorizer: witwpt.AuthorizeMemberOf(exampleTD),
			id:         stranger,
			err:        `unexpected trust domain "other.org"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.authorizer(&witsvid.SVID{ID: tt.id})
			if tt.err != "" {
				require.EqualError(t, err, tt.err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestAdaptMatcher(t *testing.T) {
	client := spiffeid.RequireFromString("spiffe://example.org/client")

	authorizer := witwpt.AdaptMatcher(spiffeid.MatchID(client))
	require.NoError(t, authorizer(&witsvid.SVID{ID: client}))

	err := authorizer(&witsvid.SVID{ID: spiffeid.RequireFromString("spiffe://example.org/other")})
	require.EqualError(t, err, `unexpected ID "spiffe://example.org/other"`)
}

func TestAdaptMatcherWithoutAMatcherRefuses(t *testing.T) {
	err := witwpt.AdaptMatcher(nil)(&witsvid.SVID{ID: spiffeid.RequireFromString("spiffe://example.org/a")})
	require.EqualError(t, err, "witwpt: no matcher to authorize with")
}

func TestAuthorizersRejectNilCredential(t *testing.T) {
	require.EqualError(t, witwpt.AuthorizeAny()(nil), "witwpt: no WIT-SVID to authorize")
	require.EqualError(t, witwpt.AuthorizeID(spiffeid.RequireFromString("spiffe://example.org/a"))(nil),
		"witwpt: no WIT-SVID to authorize")
}

package workloadapi_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/internal/test"
	"github.com/spiffe/go-spiffe/v2/internal/test/fakeworkloadapi"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJWTSourceDoesNotReturnUntilInitialUpdate(t *testing.T) {
	api := fakeworkloadapi.New(t)
	defer api.Stop()

	// Using a timeout here to detect that it doesn't return isn't ideal. Not
	// sure how to deterministically test it otherwise.
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*500)
	defer cancel()

	// Create the source. It will wait for the initial response.
	source, err := workloadapi.NewJWTSource(ctx, withAddr(api))
	if !assert.EqualError(t, err, context.DeadlineExceeded.Error()) {
		source.Close()
	}
}

func TestJWTSourceFailsCallsIfClosed(t *testing.T) {
	// Time out the test after a minute if something goes wrong.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	api := fakeworkloadapi.New(t)
	defer api.Stop()

	td := spiffeid.RequireTrustDomainFromString("domain.test")
	ca := test.NewCA(t, td)

	// Set the initial response
	api.SetJWTBundles(ca.JWTBundle())

	// Create the source. It will wait for the initial response.
	source, err := workloadapi.NewJWTSource(ctx, withAddr(api))
	require.NoError(t, err)

	// Close the source
	require.NoError(t, source.Close())

	_, err = source.FetchJWTSVID(ctx, jwtsvid.Params{})
	require.EqualError(t, err, "jwtsource: source is closed")

	_, err = source.GetJWTBundleForTrustDomain(td)
	require.EqualError(t, err, "jwtsource: source is closed")

	err = source.WaitUntilUpdated(ctx)
	require.EqualError(t, err, "jwtsource: source is closed")
}

func TestJWTSourceGetJWTBundleForTrustDomainRace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	api := fakeworkloadapi.New(t)
	defer api.Stop()

	td := spiffeid.RequireTrustDomainFromString("domain.test")
	ca := test.NewCA(t, td)

	// Set the initial response.
	api.SetJWTBundles(ca.JWTBundle())

	// Create the source. It will wait for the initial response.
	source, err := workloadapi.NewJWTSource(ctx, withAddr(api))
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, source.Close())
	}()

	// Call GetJWTBundleForTrustDomain from several goroutines
	// while repeatedly pushing JWT bundle updates through the fake Workload
	// API to trigger concurrent access.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer func() {
		close(stop)
		wg.Wait()
	}()
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, err := source.GetJWTBundleForTrustDomain(td)
				assert.NoError(t, err)
			}
		}()
	}

	for range 200 {
		api.SetJWTBundles(ca.JWTBundle())
		// Wait for the watcher to consume the update before pushing the
		// next one, so the fake Workload API's response channel (used to
		// fan the update out to the watch stream) isn't hammered faster
		// than its single consumer can drain it.
		require.NoError(t, source.WaitUntilUpdated(ctx))
	}
}

func TestJWTSourceGetsUpdates(t *testing.T) {
	// Time out the test after a minute if something goes wrong.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	api := fakeworkloadapi.New(t)
	defer api.Stop()

	// Set up the CA for a few trust domains
	domain1TD := spiffeid.RequireTrustDomainFromString("domain1.test")
	domain1CA := test.NewCA(t, domain1TD)
	domain1Bundle := domain1CA.JWTBundle()

	domain2TD := spiffeid.RequireTrustDomainFromString("domain2.test")
	domain2CA := test.NewCA(t, domain2TD)
	domain2Bundle := domain2CA.JWTBundle()

	// Set the initial response
	api.SetJWTBundles(domain1CA.JWTBundle())

	// Create the source. It will wait for the initial response.
	source, err := workloadapi.NewJWTSource(ctx, withAddr(api))
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, source.Close())
	}()

	// Assert that the bundle for domain1.test is available but not domain2.test.
	requireJWTBundle(t, source, domain1TD, domain1Bundle)
	requireNoJWTBundle(t, source, domain2TD, `jwtbundle: no JWT bundle for trust domain "domain2.test"`)

	// Set a new response
	api.SetJWTBundles(domain2CA.JWTBundle())

	// Wait for the source to be updated with the new response.
	require.NoError(t, source.WaitUntilUpdated(ctx))

	// Assert that the bundle for domain1.test is no longer available and that
	// the bundle domain2.test is now available.
	requireNoJWTBundle(t, source, domain1TD, `jwtbundle: no JWT bundle for trust domain "domain1.test"`)
	requireJWTBundle(t, source, domain2TD, domain2Bundle)
}

func TestJWTSourceHintOverridesPicker(t *testing.T) {
	// Time out the test after a minute if something goes wrong.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	api := fakeworkloadapi.New(t)
	defer api.Stop()

	td := spiffeid.RequireTrustDomainFromString("domain.test")
	ca := test.NewCA(t, td)
	api.SetJWTBundles(ca.JWTBundle())

	audience := "spiffe://domain.test/audience"
	internalSVID := ca.CreateJWTSVID(spiffeid.RequireFromPath(td, "/internal"), []string{audience}, test.WithHint("internal"))
	externalSVID := ca.CreateJWTSVID(spiffeid.RequireFromPath(td, "/external"), []string{audience}, test.WithHint("external"))
	api.SetJWTSVIDResponse(&workload.JWTSVIDResponse{
		Svids: []*workload.JWTSVID{
			{SpiffeId: internalSVID.ID.String(), Svid: internalSVID.Marshal(), Hint: internalSVID.Hint},
			{SpiffeId: externalSVID.ID.String(), Svid: externalSVID.Marshal(), Hint: externalSVID.Hint},
		},
	})

	// The picker always picks the internal JWT-SVID.
	source, err := workloadapi.NewJWTSource(ctx, withAddr(api),
		workloadapi.WithDefaultJWTSVIDPicker(func(svids []*jwtsvid.SVID) *jwtsvid.SVID {
			for _, svid := range svids {
				if svid.Hint == "internal" {
					return svid
				}
			}
			return nil
		}))
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, source.Close())
	}()

	svid, err := source.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience})
	require.NoError(t, err)
	require.Equal(t, internalSVID.ID, svid.ID)

	svid, err = source.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience, Hint: "external"})
	require.NoError(t, err)
	require.Equal(t, externalSVID.ID, svid.ID)
	require.Equal(t, "external", svid.Hint)

	_, err = source.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience, Hint: "other"})
	require.EqualError(t, err, `no JWT-SVID found with hint "other"`)
}

func TestJWTSourceFetchJWTSVIDFailsWhenPickerReturnsNil(t *testing.T) {
	// Time out the test after a minute if something goes wrong.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	api := fakeworkloadapi.New(t)
	defer api.Stop()

	td := spiffeid.RequireTrustDomainFromString("domain.test")
	ca := test.NewCA(t, td)
	api.SetJWTBundles(ca.JWTBundle())

	audience := "spiffe://domain.test/audience"
	svid := ca.CreateJWTSVID(spiffeid.RequireFromPath(td, "/workload"), []string{audience})
	api.SetJWTSVIDResponse(&workload.JWTSVIDResponse{
		Svids: []*workload.JWTSVID{
			{SpiffeId: svid.ID.String(), Svid: svid.Marshal()},
		},
	})

	// Create the source with a picker that does not pick any JWT-SVID.
	source, err := workloadapi.NewJWTSource(ctx, withAddr(api),
		workloadapi.WithDefaultJWTSVIDPicker(func([]*jwtsvid.SVID) *jwtsvid.SVID {
			return nil
		}))
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, source.Close())
	}()

	got, err := source.FetchJWTSVID(ctx, jwtsvid.Params{Audience: audience})
	require.EqualError(t, err, "jwtsource: JWT-SVID picker returned nil")
	require.Nil(t, got)
}

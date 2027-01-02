package workloadapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/internal/test"
	"github.com/spiffe/go-spiffe/v2/internal/test/fakeworkloadapi"
	"github.com/spiffe/go-spiffe/v2/logger"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	td           = spiffeid.RequireTrustDomainFromString("example.org")
	federatedTD  = spiffeid.RequireTrustDomainFromString("federated.test")
	fooID        = spiffeid.RequireFromPath(td, "/foo")
	barID        = spiffeid.RequireFromPath(td, "/bar")
	bazID        = spiffeid.RequireFromPath(td, "/baz")
	hintInternal = "internal usage"
	hintExternal = "external usage"
)

func TestFetchX509SVID(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, err := New(context.Background(), WithAddr(wl.Addr()))
	require.NoError(t, err)
	defer c.Close()
	hint := "internal usage"

	resp := &fakeworkloadapi.X509SVIDResponse{
		Bundle: ca.X509Bundle(),
		SVIDs:  makeX509SVIDs(ca, hint, fooID, barID),
	}

	wl.SetX509SVIDResponse(resp)
	svid, err := c.FetchX509SVID(context.Background())

	require.NoError(t, err)
	assertX509SVID(t, svid, fooID, resp.SVIDs[0].Certificates, hint)
}

func TestFetchX509SVIDs(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, err := New(context.Background(), WithAddr(wl.Addr()))
	require.NoError(t, err)
	defer c.Close()

	fooSVID := ca.CreateX509SVID(fooID, test.WithHint(hintInternal))
	barSVID := ca.CreateX509SVID(barID, test.WithHint(hintExternal))
	duplicatedHintSVID := ca.CreateX509SVID(bazID, test.WithHint(hintInternal))
	emptyHintSVID1 := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/empty1"), test.WithHint(""))
	emptyHintSVID2 := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/empty2"), test.WithHint(""))

	resp := &fakeworkloadapi.X509SVIDResponse{
		Bundle: ca.X509Bundle(),
		SVIDs:  []*x509svid.SVID{fooSVID, barSVID, duplicatedHintSVID, emptyHintSVID1, emptyHintSVID2},
	}
	wl.SetX509SVIDResponse(resp)

	svids, err := c.FetchX509SVIDs(context.Background())

	require.NoError(t, err)
	// Assert that the response contains the expected SVIDs, and does not contain the SVID with duplicated hint
	require.Len(t, svids, 4)
	assertX509SVID(t, svids[0], fooID, resp.SVIDs[0].Certificates, hintInternal)
	assertX509SVID(t, svids[1], barID, resp.SVIDs[1].Certificates, hintExternal)
	assertX509SVID(t, svids[2], emptyHintSVID1.ID, resp.SVIDs[3].Certificates, "")
	assertX509SVID(t, svids[3], emptyHintSVID2.ID, resp.SVIDs[4].Certificates, "")
}

func TestFetchX509Bundles(t *testing.T) {
	ca := test.NewCA(t, td)
	federatedCA := test.NewCA(t, federatedTD)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, err := New(context.Background(), WithAddr(wl.Addr()))
	require.NoError(t, err)
	defer c.Close()

	wl.SetX509Bundles(ca.X509Bundle(), federatedCA.X509Bundle())

	bundles, err := c.FetchX509Bundles(context.Background())

	require.NoError(t, err)
	assert.Equal(t, 2, bundles.Len())
	assertX509Bundle(t, bundles, td, ca.X509Bundle())
	assertX509Bundle(t, bundles, federatedTD, federatedCA.X509Bundle())
}

func TestWatchX509Bundles(t *testing.T) {
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()

	var wg sync.WaitGroup
	defer wg.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	backoffStrategy := newTestBackoffStrategy(ctx)

	c, err := New(context.Background(), WithAddr(wl.Addr()), WithBackoffStrategy(backoffStrategy))
	require.NoError(t, err)
	defer c.Close()

	tw := newTestWatcher(t)
	wg.Add(1)
	go func() {
		_ = c.WatchX509Bundles(ctx, tw)
		wg.Done()
	}()

	// test PermissionDenied
	tw.WaitForUpdates(1)
	require.Len(t, tw.Errors(), 1)
	require.Len(t, tw.X509Bundles(), 0)

	// test first update
	ca1 := test.NewCA(t, td)
	wl.SetX509Bundles(ca1.X509Bundle())
	backoffStrategy.Resume()

	tw.WaitForUpdates(1)

	require.Len(t, tw.Errors(), 1)
	update := tw.X509Bundles()[len(tw.X509Bundles())-1]
	assertX509Bundle(t, update, td, ca1.X509Bundle())

	// test second update
	ca2 := test.NewCA(t, td)
	wl.SetX509Bundles(ca2.X509Bundle())

	tw.WaitForUpdates(1)

	require.Len(t, tw.Errors(), 1)
	update = tw.X509Bundles()[len(tw.X509Bundles())-1]
	assertX509Bundle(t, update, td, ca2.X509Bundle())

	// test error
	wl.Stop()
	tw.WaitForUpdates(1)
	assert.Len(t, tw.Errors(), 2)

	// The watcher is notified of the error before the client backs off, so
	// wait for the watch to return before counting the backoffs.
	cancel()
	wg.Wait()

	// Assert that there was the expected number of backoffs.
	assert.Equal(t, 2, backoffStrategy.BackedOff())
}

func TestFetchX509Context(t *testing.T) {
	ca := test.NewCA(t, td)
	federatedCA := test.NewCA(t, federatedTD)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, err := New(context.Background(), WithAddr(wl.Addr()))
	require.NoError(t, err)
	defer c.Close()

	fooSVID := ca.CreateX509SVID(fooID, test.WithHint(hintInternal))
	barSVID := ca.CreateX509SVID(barID, test.WithHint(hintExternal))
	duplicatedHintSVID := ca.CreateX509SVID(bazID, test.WithHint(hintInternal))
	emptyHintSVID1 := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/empty1"), test.WithHint(""))
	emptyHintSVID2 := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/empty2"), test.WithHint(""))

	svids := []*x509svid.SVID{fooSVID, barSVID, duplicatedHintSVID, emptyHintSVID1, emptyHintSVID2}

	resp := &fakeworkloadapi.X509SVIDResponse{
		Bundle:           ca.X509Bundle(),
		SVIDs:            svids,
		FederatedBundles: []*x509bundle.Bundle{federatedCA.X509Bundle()},
	}
	wl.SetX509SVIDResponse(resp)

	x509Ctx, err := c.FetchX509Context(context.Background())

	require.NoError(t, err)
	// inspect svids
	require.Len(t, x509Ctx.SVIDs, 4)
	assertX509SVID(t, x509Ctx.SVIDs[0], fooID, resp.SVIDs[0].Certificates, hintInternal)
	assertX509SVID(t, x509Ctx.SVIDs[1], barID, resp.SVIDs[1].Certificates, hintExternal)
	assertX509SVID(t, x509Ctx.SVIDs[2], emptyHintSVID1.ID, resp.SVIDs[3].Certificates, "")
	assertX509SVID(t, x509Ctx.SVIDs[3], emptyHintSVID2.ID, resp.SVIDs[4].Certificates, "")

	// inspect bundles
	assert.Equal(t, 2, x509Ctx.Bundles.Len())
	assertX509Bundle(t, x509Ctx.Bundles, td, ca.X509Bundle())
	assertX509Bundle(t, x509Ctx.Bundles, federatedTD, federatedCA.X509Bundle())

	// Now set the next response with an empty federated bundle and assert that the call
	// still succeeds.
	wl.SetX509SVIDResponse(&fakeworkloadapi.X509SVIDResponse{
		Bundle:           ca.X509Bundle(),
		SVIDs:            svids,
		FederatedBundles: []*x509bundle.Bundle{x509bundle.FromX509Authorities(federatedCA.Bundle().TrustDomain(), nil)},
	})

	x509Ctx, err = c.FetchX509Context(context.Background())
	require.NoError(t, err)
	// inspect svids
	require.Len(t, x509Ctx.SVIDs, 4)
	assertX509SVID(t, x509Ctx.SVIDs[0], fooID, resp.SVIDs[0].Certificates, hintInternal)
	assertX509SVID(t, x509Ctx.SVIDs[1], barID, resp.SVIDs[1].Certificates, hintExternal)
	assertX509SVID(t, x509Ctx.SVIDs[2], emptyHintSVID1.ID, resp.SVIDs[3].Certificates, "")
	assertX509SVID(t, x509Ctx.SVIDs[3], emptyHintSVID2.ID, resp.SVIDs[4].Certificates, "")
}

func TestWatchX509Context(t *testing.T) {
	ca := test.NewCA(t, td)
	federatedCA := test.NewCA(t, federatedTD)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	backoffStrategy := newTestBackoffStrategy(ctx)

	c, err := New(context.Background(), WithAddr(wl.Addr()), WithBackoffStrategy(backoffStrategy))
	require.NoError(t, err)
	defer c.Close()

	tw := newTestWatcher(t)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		_ = c.WatchX509Context(ctx, tw)
		wg.Done()
	}()

	// test PermissionDenied
	tw.WaitForUpdates(1)
	require.Len(t, tw.Errors(), 1)
	require.Len(t, tw.X509Contexts(), 0)

	fooSVID := ca.CreateX509SVID(fooID, test.WithHint(hintInternal))
	barSVID := ca.CreateX509SVID(barID, test.WithHint(hintExternal))
	duplicatedHintSVID := ca.CreateX509SVID(bazID, test.WithHint(hintInternal))
	emptyHintSVID1 := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/empty1"), test.WithHint(""))
	emptyHintSVID2 := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/empty2"), test.WithHint(""))

	svids := []*x509svid.SVID{fooSVID, barSVID, duplicatedHintSVID, emptyHintSVID1, emptyHintSVID2}

	// test first update
	resp := &fakeworkloadapi.X509SVIDResponse{
		Bundle:           ca.X509Bundle(),
		SVIDs:            svids,
		FederatedBundles: []*x509bundle.Bundle{federatedCA.X509Bundle()},
	}
	wl.SetX509SVIDResponse(resp)
	backoffStrategy.Resume()

	tw.WaitForUpdates(1)

	require.Len(t, tw.Errors(), 1)
	require.Len(t, tw.X509Contexts(), 1)
	update := tw.X509Contexts()[len(tw.X509Contexts())-1]
	// inspect svids
	require.Len(t, update.SVIDs, 4)
	assertX509SVID(t, update.SVIDs[0], fooID, resp.SVIDs[0].Certificates, hintInternal)
	assertX509SVID(t, update.SVIDs[1], barID, resp.SVIDs[1].Certificates, hintExternal)
	assertX509SVID(t, update.SVIDs[2], emptyHintSVID1.ID, resp.SVIDs[3].Certificates, "")
	assertX509SVID(t, update.SVIDs[3], emptyHintSVID2.ID, resp.SVIDs[4].Certificates, "")
	// inspect bundles
	assert.Equal(t, 2, update.Bundles.Len())
	assertX509Bundle(t, update.Bundles, td, ca.X509Bundle())
	assertX509Bundle(t, update.Bundles, federatedTD, federatedCA.X509Bundle())

	bazSVID := ca.CreateX509SVID(bazID, test.WithHint(hintExternal))
	// test second update
	resp = &fakeworkloadapi.X509SVIDResponse{
		Bundle: ca.X509Bundle(),
		SVIDs:  []*x509svid.SVID{bazSVID},
	}

	wl.SetX509SVIDResponse(resp)

	tw.WaitForUpdates(1)

	require.Len(t, tw.Errors(), 1)
	require.Len(t, tw.X509Contexts(), 2)
	update = tw.X509Contexts()[len(tw.X509Contexts())-1]
	// inspect svids
	require.Len(t, update.SVIDs, 1)
	assertX509SVID(t, update.SVIDs[0], bazID, resp.SVIDs[0].Certificates, hintExternal)
	// inspect bundles
	assert.Equal(t, 1, update.Bundles.Len())
	assertX509Bundle(t, update.Bundles, td, ca.X509Bundle())

	// test error
	wl.Stop()
	tw.WaitForUpdates(1)
	assert.Len(t, tw.Errors(), 2)

	cancel()
	wg.Wait()

	// Assert that there was the expected number of backoffs.
	assert.Equal(t, 2, backoffStrategy.BackedOff())
}

func TestFetchJWTSVID(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, _ := New(context.Background(), WithAddr(wl.Addr()))
	defer c.Close()

	subjectID := spiffeid.RequireFromPath(td, "/subject")
	audienceID := spiffeid.RequireFromPath(td, "/audience")
	extraAudienceID := spiffeid.RequireFromPath(td, "/extra_audience")
	svid := ca.CreateJWTSVID(subjectID, []string{audienceID.String(), extraAudienceID.String()}, test.WithHint("internal usage"))
	respJWT := makeJWTSVIDResponse(svid)
	wl.SetJWTSVIDResponse(respJWT)

	params := jwtsvid.Params{
		Subject:        subjectID,
		Audience:       audienceID.String(),
		ExtraAudiences: []string{extraAudienceID.String()},
	}

	jwtSvid, err := c.FetchJWTSVID(context.Background(), params)

	require.NoError(t, err)
	assertJWTSVID(t, jwtSvid, subjectID, svid.Marshal(), svid.Hint, audienceID.String(), extraAudienceID.String())
}

func TestFetchJWTSVIDWithHint(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, _ := New(context.Background(), WithAddr(wl.Addr()))
	defer c.Close()

	internalID := spiffeid.RequireFromPath(td, "/internal")
	externalID := spiffeid.RequireFromPath(td, "/external")
	audienceID := spiffeid.RequireFromPath(td, "/audience")
	internalSVID := ca.CreateJWTSVID(internalID, []string{audienceID.String()}, test.WithHint("internal"))
	externalSVID := ca.CreateJWTSVID(externalID, []string{audienceID.String()}, test.WithHint("external"))

	t.Run("picks the JWT-SVID with the hint", func(t *testing.T) {
		wl.SetJWTSVIDResponse(makeJWTSVIDResponse(internalSVID, externalSVID))

		svid, err := c.FetchJWTSVID(context.Background(), jwtsvid.Params{
			Audience: audienceID.String(),
			Hint:     "external",
		})
		require.NoError(t, err)
		assertJWTSVID(t, svid, externalID, externalSVID.Marshal(), "external", audienceID.String())
	})

	t.Run("fails when no JWT-SVID has the hint", func(t *testing.T) {
		wl.SetJWTSVIDResponse(makeJWTSVIDResponse(internalSVID, externalSVID))

		svid, err := c.FetchJWTSVID(context.Background(), jwtsvid.Params{
			Audience: audienceID.String(),
			Hint:     "other",
		})
		require.EqualError(t, err, `no JWT-SVID found with hint "other"`)
		require.Nil(t, svid)
	})

	t.Run("only parses the JWT-SVID with the hint", func(t *testing.T) {
		resp := makeJWTSVIDResponse(internalSVID, externalSVID)
		resp.Svids[0].Svid = "not a token"
		wl.SetJWTSVIDResponse(resp)

		svid, err := c.FetchJWTSVID(context.Background(), jwtsvid.Params{
			Audience: audienceID.String(),
			Hint:     "external",
		})
		require.NoError(t, err)
		assertJWTSVID(t, svid, externalID, externalSVID.Marshal(), "external", audienceID.String())
	})

	t.Run("checks the hint of the JWT-SVID for the subject", func(t *testing.T) {
		// With a subject, the Workload API only returns the JWT-SVID for it.
		wl.SetJWTSVIDResponse(makeJWTSVIDResponse(internalSVID))

		svid, err := c.FetchJWTSVID(context.Background(), jwtsvid.Params{
			Audience: audienceID.String(),
			Subject:  internalID,
			Hint:     "internal",
		})
		require.NoError(t, err)
		assertJWTSVID(t, svid, internalID, internalSVID.Marshal(), "internal", audienceID.String())

		svid, err = c.FetchJWTSVID(context.Background(), jwtsvid.Params{
			Audience: audienceID.String(),
			Subject:  internalID,
			Hint:     "external",
		})
		require.EqualError(t, err, `no JWT-SVID found with hint "external"`)
		require.Nil(t, svid)
	})
}

func TestFetchJWTSVIDs(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, _ := New(context.Background(), WithAddr(wl.Addr()))
	defer c.Close()

	subjectID := spiffeid.RequireFromPath(td, "/subject")
	extraSubjectID := spiffeid.RequireFromPath(td, "/extra_subject")
	duplicatedHintID := spiffeid.RequireFromPath(td, "/somePath")
	audienceID := spiffeid.RequireFromPath(td, "/audience")
	extraAudienceID := spiffeid.RequireFromPath(td, "/extra_audience")
	subjectSVID := ca.CreateJWTSVID(subjectID, []string{audienceID.String(), extraAudienceID.String()}, test.WithHint("internal usage"))
	extraSubjectSVID := ca.CreateJWTSVID(extraSubjectID, []string{audienceID.String(), extraAudienceID.String()}, test.WithHint("external usage"))
	duplicatedHintSVID := ca.CreateJWTSVID(duplicatedHintID, []string{audienceID.String(), extraAudienceID.String()}, test.WithHint("internal usage"))
	emptyHintSVID1 := ca.CreateJWTSVID(extraSubjectID, []string{audienceID.String(), extraAudienceID.String()}, test.WithHint(""))
	emptyHintSVID2 := ca.CreateJWTSVID(duplicatedHintID, []string{audienceID.String(), extraAudienceID.String()}, test.WithHint(""))
	respJWT := makeJWTSVIDResponse(subjectSVID, extraSubjectSVID, duplicatedHintSVID, emptyHintSVID1, emptyHintSVID2)
	wl.SetJWTSVIDResponse(respJWT)

	params := jwtsvid.Params{
		Subject:        subjectID,
		Audience:       audienceID.String(),
		ExtraAudiences: []string{extraAudienceID.String()},
	}

	jwtSvid, err := c.FetchJWTSVIDs(context.Background(), params)

	require.NoError(t, err)
	// Assert that the response contains the expected SVIDs, and does not contain the SVID with duplicated hint
	require.Len(t, jwtSvid, 4)
	assertJWTSVID(t, jwtSvid[0], subjectID, subjectSVID.Marshal(), subjectSVID.Hint, audienceID.String(), extraAudienceID.String())
	assertJWTSVID(t, jwtSvid[1], extraSubjectID, extraSubjectSVID.Marshal(), extraSubjectSVID.Hint, audienceID.String(), extraAudienceID.String())
	assertJWTSVID(t, jwtSvid[2], emptyHintSVID1.ID, emptyHintSVID1.Marshal(), emptyHintSVID1.Hint, audienceID.String(), extraAudienceID.String())
	assertJWTSVID(t, jwtSvid[3], emptyHintSVID2.ID, emptyHintSVID2.Marshal(), emptyHintSVID2.Hint, audienceID.String(), extraAudienceID.String())
}

func TestFetchJWTBundles(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, err := New(context.Background(), WithAddr(wl.Addr()))
	require.NoError(t, err)
	defer c.Close()

	wl.SetJWTBundles(ca.JWTBundle())

	bundleSet, err := c.FetchJWTBundles(context.Background())

	require.NoError(t, err)
	assertJWTBundle(t, bundleSet, td, ca.JWTBundle())
}

func TestWithSlogger(t *testing.T) {
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()

	buf := new(bytes.Buffer)
	log := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ctx, cancel := context.WithCancel(context.Background())

	c, err := New(context.Background(), WithAddr(wl.Addr()), WithBackoffStrategy(newTestBackoffStrategy(ctx)), WithSlogger(log))
	require.NoError(t, err)
	defer c.Close()

	tw := newTestWatcher(t)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		_ = c.WatchX509Context(ctx, tw)
		wg.Done()
	}()

	// The fake Workload API starts with PermissionDenied, which the client logs.
	tw.WaitForUpdates(1)
	cancel()
	wg.Wait()

	require.Contains(t, buf.String(), `level=DEBUG msg="Watching X.509 contexts"`)
	require.Contains(t, buf.String(), `level=ERROR msg="Failed to watch the Workload API`)
}

func TestWatchJWTBundles(t *testing.T) {
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()

	var wg sync.WaitGroup
	defer wg.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	backoffStrategy := newTestBackoffStrategy(ctx)

	c, err := New(context.Background(), WithAddr(wl.Addr()), WithBackoffStrategy(backoffStrategy))
	require.NoError(t, err)
	defer c.Close()

	tw := newTestWatcher(t)
	wg.Add(1)
	go func() {
		_ = c.WatchJWTBundles(ctx, tw)
		wg.Done()
	}()

	// test PermissionDenied
	tw.WaitForUpdates(1)
	require.Len(t, tw.Errors(), 1)
	require.Len(t, tw.JwtBundles(), 0)

	// test first update
	ca1 := test.NewCA(t, td)
	wl.SetJWTBundles(ca1.JWTBundle())
	backoffStrategy.Resume()

	tw.WaitForUpdates(1)

	require.Len(t, tw.Errors(), 1)
	update := tw.JwtBundles()[len(tw.JwtBundles())-1]
	assertJWTBundle(t, update, td, ca1.JWTBundle())

	// test second update
	ca2 := test.NewCA(t, td)
	wl.SetJWTBundles(ca2.JWTBundle())

	tw.WaitForUpdates(1)

	require.Len(t, tw.Errors(), 1)
	update = tw.JwtBundles()[len(tw.JwtBundles())-1]
	assertJWTBundle(t, update, td, ca2.JWTBundle())

	// test error
	wl.Stop()
	tw.WaitForUpdates(1)
	assert.Len(t, tw.Errors(), 2)

	// The watcher is notified of the error before the client backs off, so
	// wait for the watch to return before counting the backoffs.
	cancel()
	wg.Wait()

	// Assert that there was the expected number of backoffs.
	assert.Equal(t, 2, backoffStrategy.BackedOff())
}

func TestValidateJWTSVID(t *testing.T) {
	ca := test.NewCA(t, td)
	wl := fakeworkloadapi.New(t)
	defer wl.Stop()
	c, err := New(context.Background(), WithAddr(wl.Addr()))
	require.NoError(t, err)
	defer c.Close()

	workloadID := spiffeid.RequireFromPath(td, "/workload")
	audience := []string{"spiffe://example.org/me", "spiffe://example.org/me_too"}
	token := ca.CreateJWTSVID(workloadID, audience)

	t.Run("first audience is valid", func(t *testing.T) {
		jwtSvid, err := c.ValidateJWTSVID(context.Background(), token.Marshal(), audience[0])

		assert.NoError(t, err)
		assertJWTSVID(t, jwtSvid, workloadID, token.Marshal(), "", audience...)
	})

	t.Run("second audience is valid", func(t *testing.T) {
		jwtSvid, err := c.ValidateJWTSVID(context.Background(), token.Marshal(), audience[1])

		assert.NoError(t, err)
		assertJWTSVID(t, jwtSvid, workloadID, token.Marshal(), "", audience...)
	})

	t.Run("invalid audience returns error", func(t *testing.T) {
		jwtSvid, err := c.ValidateJWTSVID(context.Background(), token.Marshal(), "spiffe://example.org/not_me")

		assert.NotNil(t, err)
		assert.Nil(t, jwtSvid)
	})
}

func makeX509SVIDs(ca *test.CA, hint string, ids ...spiffeid.ID) []*x509svid.SVID {
	svids := []*x509svid.SVID{}
	for _, id := range ids {
		svids = append(svids, ca.CreateX509SVID(id, test.WithHint(hint)))
	}
	return svids
}

func makeJWTSVIDResponse(svids ...*jwtsvid.SVID) *workload.JWTSVIDResponse {
	respSVIDS := []*workload.JWTSVID{}
	for _, svid := range svids {
		respSVID := &workload.JWTSVID{
			SpiffeId: svid.ID.String(),
			Svid:     svid.Marshal(),
			Hint:     svid.Hint,
		}
		respSVIDS = append(respSVIDS, respSVID)
	}
	return &workload.JWTSVIDResponse{
		Svids: respSVIDS,
	}
}

func assertX509SVID(tb testing.TB, svid *x509svid.SVID, spiffeID spiffeid.ID, certificates []*x509.Certificate, hint string) {
	assert.Equal(tb, spiffeID, svid.ID)
	assert.Equal(tb, certificates, svid.Certificates)
	assert.Equal(tb, hint, svid.Hint)
	assert.NotEmpty(tb, svid.PrivateKey)
}

func assertX509Bundle(tb testing.TB, bundleSet *x509bundle.Set, trustDomain spiffeid.TrustDomain, expectedBundle *x509bundle.Bundle) {
	b, ok := bundleSet.Get(trustDomain)
	require.True(tb, ok)
	assert.Equal(tb, b, expectedBundle)
}

func assertJWTBundle(tb testing.TB, bundleSet *jwtbundle.Set, trustDomain spiffeid.TrustDomain, expectedBundle *jwtbundle.Bundle) {
	b, ok := bundleSet.Get(trustDomain)
	require.True(tb, ok)
	assert.Equal(tb, b, expectedBundle)
}

func assertJWTSVID(t testing.TB, jwtSvid *jwtsvid.SVID, subjectID spiffeid.ID, token, hint string, audience ...string) {
	assert.Equal(t, subjectID.String(), jwtSvid.ID.String())
	assert.Equal(t, audience, jwtSvid.Audience)
	assert.NotNil(t, jwtSvid.Claims)
	assert.NotEmpty(t, jwtSvid.Expiry)
	assert.Equal(t, token, jwtSvid.Marshal())
	assert.Equal(t, hint, jwtSvid.Hint)
}

type testWatcher struct {
	t            *testing.T
	mu           sync.Mutex
	x509Contexts []*X509Context
	jwtBundles   []*jwtbundle.Set
	x509Bundles  []*x509bundle.Set
	errors       []error
	updateSignal chan struct{}
}

func newTestWatcher(t *testing.T) *testWatcher {
	return &testWatcher{
		t:            t,
		updateSignal: make(chan struct{}, 100),
	}
}

func (w *testWatcher) X509Contexts() []*X509Context {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.x509Contexts
}

func (w *testWatcher) JwtBundles() []*jwtbundle.Set {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.jwtBundles
}

func (w *testWatcher) X509Bundles() []*x509bundle.Set {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.x509Bundles
}

func (w *testWatcher) Errors() []error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.errors
}

func (w *testWatcher) OnX509ContextUpdate(u *X509Context) {
	w.mu.Lock()
	w.x509Contexts = append(w.x509Contexts, u)
	w.mu.Unlock()
	w.updateSignal <- struct{}{}
}

func (w *testWatcher) OnX509ContextWatchError(err error) {
	w.mu.Lock()
	w.errors = append(w.errors, err)
	w.mu.Unlock()
	w.updateSignal <- struct{}{}
}
func (w *testWatcher) OnJWTBundlesUpdate(u *jwtbundle.Set) {
	w.mu.Lock()
	w.jwtBundles = append(w.jwtBundles, u)
	w.mu.Unlock()
	w.updateSignal <- struct{}{}
}

func (w *testWatcher) OnX509BundlesUpdate(u *x509bundle.Set) {
	w.mu.Lock()
	w.x509Bundles = append(w.x509Bundles, u)
	w.mu.Unlock()
	w.updateSignal <- struct{}{}
}

func (w *testWatcher) OnJWTBundlesWatchError(err error) {
	w.mu.Lock()
	w.errors = append(w.errors, err)
	w.mu.Unlock()
	w.updateSignal <- struct{}{}
}

func (w *testWatcher) OnX509BundlesWatchError(err error) {
	w.mu.Lock()
	w.errors = append(w.errors, err)
	w.mu.Unlock()
	w.updateSignal <- struct{}{}
}

func (w *testWatcher) WaitForUpdates(expectedNumUpdates int) {
	numUpdates := 0
	timeoutSignal := time.After(10 * time.Second)
	for {
		select {
		case <-w.updateSignal:
			numUpdates++
		case <-timeoutSignal:
			require.Fail(w.t, "Timeout exceeding waiting for updates.")
		}
		if numUpdates == expectedNumUpdates {
			return
		}
	}
}

// testBackoffStrategy creates backoffs that hold the client until the test
// calls Resume or the context is done. A watch never retries on its own, so
// the tests control when the client retries instead of depending on timing.
type testBackoffStrategy struct {
	ctx       context.Context
	resume    chan struct{}
	backedOff atomic.Int32
}

func newTestBackoffStrategy(ctx context.Context) *testBackoffStrategy {
	return &testBackoffStrategy{
		ctx:    ctx,
		resume: make(chan struct{}, 1),
	}
}

func (s *testBackoffStrategy) NewBackoff() Backoff {
	return testBackoff{strategy: s}
}

// Resume lets the client retry after its current or next backoff.
func (s *testBackoffStrategy) Resume() {
	s.resume <- struct{}{}
}

func (s *testBackoffStrategy) BackedOff() int {
	return int(s.backedOff.Load())
}

type testBackoff struct {
	strategy *testBackoffStrategy
}

func (b testBackoff) Next() time.Duration {
	b.strategy.backedOff.Add(1)
	select {
	case <-b.strategy.resume:
	case <-b.strategy.ctx.Done():
	}
	return 0
}

func (b testBackoff) Reset() {}

func TestHandleWatchError(t *testing.T) {
	c := &Client{config: clientConfig{log: logger.Null}}

	t.Run("retries on server-sent Canceled while caller context is active", func(t *testing.T) {
		bo := newTestBackoffStrategy(t.Context())
		bo.Resume()
		err := c.handleWatchError(t.Context(), status.Error(codes.Canceled, "server canceled"), bo.NewBackoff())
		require.NoError(t, err)
		require.Equal(t, 1, bo.BackedOff())
	})

	t.Run("stops when caller context is canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		bo := newTestBackoffStrategy(t.Context())
		err := c.handleWatchError(ctx, status.Error(codes.Canceled, "context canceled"), bo.NewBackoff())
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 0, bo.BackedOff())
	})

	t.Run("stops on InvalidArgument", func(t *testing.T) {
		bo := newTestBackoffStrategy(t.Context())
		want := status.Error(codes.InvalidArgument, "missing security header")
		err := c.handleWatchError(t.Context(), want, bo.NewBackoff())
		require.ErrorIs(t, err, want)
		require.Equal(t, 0, bo.BackedOff())
	})
}

package witgrpc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// ServerOption configures the server side of WIT authentication.
type ServerOption interface {
	configureServer(*serverConfig)
}

type serverConfig struct {
	trustedTransport bool
	onError          func(ctx context.Context, fullMethod string, err error)
}

type serverOption func(*serverConfig)

func (fn serverOption) configureServer(c *serverConfig) { fn(c) }

// WithErrorHandler registers a callback invoked with the reason an RPC was
// rejected, but not for a replay check the caller abandoned. Verification failures
// are *witwpt.Error with a Stage; authorization and channel failures are not.
func WithErrorHandler(
	handler func(ctx context.Context, fullMethod string, err error)) ServerOption {
	return serverOption(func(c *serverConfig) {
		c.onError = handler
	})
}

// ServerInterceptors returns unary and stream interceptors that authenticate and
// authorize every RPC, rejecting with Unauthenticated, PermissionDenied or Unavailable.
// It fails if an argument is nil. Replays are caught only by a shared replay cache.
func ServerInterceptors(verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, opts ...ServerOption,
) (grpc.UnaryServerInterceptor, grpc.StreamServerInterceptor, error) {
	config, err := newServerConfig(verifier, audience, authorizer, opts)
	if err != nil {
		return nil, nil, err
	}

	unary := func(ctx context.Context, req any, info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler) (any, error) {
		svid, err := authenticate(ctx, info.FullMethod, verifier, audience, authorizer, config)
		if err != nil {
			return nil, err
		}
		return handler(forHandler(ctx, svid), req)
	}
	stream := func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo,
		handler grpc.StreamHandler) error {
		ctx := ss.Context()
		svid, err := authenticate(ctx, info.FullMethod, verifier, audience, authorizer, config)
		if err != nil {
			return err
		}
		return handler(srv, &wrappedStream{ServerStream: ss, ctx: forHandler(ctx, svid)})
	}
	return unary, stream, nil
}

func newServerConfig(verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, opts []ServerOption) (*serverConfig, error) {
	switch {
	case verifier == nil:
		return nil, wrapErr(errors.New("no verifier provided"))
	case audience == nil:
		return nil, wrapErr(errors.New("no audience matcher provided"))
	case authorizer == nil:
		return nil, wrapErr(errors.New("no authorizer provided"))
	}
	config := &serverConfig{}
	for _, opt := range opts {
		opt.configureServer(config)
	}
	return config, nil
}

// authenticate returns the verified peer, or the status to end the RPC with.
func authenticate(ctx context.Context, fullMethod string, verifier *witwpt.Verifier,
	audience witwpt.AudienceMatcher, authorizer witwpt.Authorizer,
	config *serverConfig) (*witsvid.SVID, error) {
	svid, code, err := check(ctx, verifier, audience, authorizer, config)
	if err == nil {
		return svid, nil
	}
	// A replay check the caller abandoned is not a rejection, but a rejection
	// followed by the caller leaving still is, so the error decides, not ctx.
	abandoned := errors.Is(err, context.Canceled) && ctx.Err() != nil
	if config.onError != nil && !abandoned {
		config.onError(ctx, fullMethod, err)
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	return nil, status.Error(code, code.String())
}

// check returns the verified and authorized peer, or the code to reject with and why.
func check(ctx context.Context, verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, config *serverConfig) (*witsvid.SVID, codes.Code, error) {
	svid, err := verifyPeer(ctx, verifier, audience, config)
	if err != nil {
		var verr *witwpt.Error
		if errors.As(err, &verr) && verr.Stage == witwpt.StageReplayCache {
			return nil, codes.Unavailable, err
		}
		// Matches grpc-go's own use of Unauthenticated when per-RPC credentials
		// fail its transport-security check.
		return nil, codes.Unauthenticated, err
	}
	if err := authorizer(svid); err != nil {
		return nil, codes.PermissionDenied,
			wrapErr(fmt.Errorf("peer %s is not authorized: %w", svid.ID, err))
	}
	return svid, codes.OK, nil
}

func verifyPeer(ctx context.Context, verifier *witwpt.Verifier,
	audience witwpt.AudienceMatcher, config *serverConfig) (*witsvid.SVID, error) {
	if !config.trustedTransport {
		var authInfo credentials.AuthInfo
		if p, ok := peer.FromContext(ctx); ok {
			authInfo = p.AuthInfo
		}
		if err := requirePrivacy(authInfo); err != nil {
			return nil, err
		}
	}

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, &witwpt.Error{
			Stage: witwpt.StageWIT,
			Err:   errors.New("no metadata on the incoming RPC"),
		}
	}

	// wpt-02 §2: exactly one of each. Taking element [0] and ignoring the rest
	// would let an RPC that an intermediary reads as a joined list be parsed
	// differently here.
	witToken, err := exactlyOne(md, MetadataKeyWIT)
	if err != nil {
		return nil, &witwpt.Error{Stage: witwpt.StageWIT, Err: err}
	}
	authorization, err := exactlyOne(md, metadataKeyAuthorization)
	if err != nil {
		return nil, &witwpt.Error{Stage: witwpt.StageProof, Err: err}
	}
	proofToken, err := wptCredential(authorization)
	if err != nil {
		return nil, &witwpt.Error{Stage: witwpt.StageProof, Err: err}
	}
	if len(md.Get(metadataKeyTxnToken)) > 0 {
		return nil, &witwpt.Error{Stage: witwpt.StageProof, Err: errTxnToken}
	}

	return verifier.Verify(ctx, witToken, proofToken, audience)
}

// exactlyOne returns the single value of a metadata key, rejecting duplication.
// An empty string is returned with no error when the key is absent, so the core
// reports the missing token with its own message.
func exactlyOne(md metadata.MD, key string) (string, error) {
	values := md.Get(key)
	switch len(values) {
	case 0:
		return "", nil
	case 1:
		return values[0], nil
	default:
		return "", fmt.Errorf("expected exactly one %q value, got %d", key, len(values))
	}
}

// wptCredential returns the token68 credential of a WPT-scheme authorization
// value. An empty value returns an empty string, leaving witwpt to report it.
func wptCredential(authorization string) (string, error) {
	if authorization == "" {
		return "", nil
	}
	scheme, credential, _ := strings.Cut(authorization, " ")
	if !strings.EqualFold(scheme, AuthScheme) {
		return "", fmt.Errorf("authorization does not use the %s scheme", AuthScheme)
	}
	credential = strings.TrimLeft(credential, " ")
	if credential == "" {
		return "", fmt.Errorf("authorization has no %s credential", AuthScheme)
	}
	return credential, nil
}

// forHandler returns ctx carrying the peer and without the tokens in its incoming
// metadata, so a handler forwarding metadata onward cannot replay them by accident.
func forHandler(ctx context.Context, svid *witsvid.SVID) context.Context {
	ctx = context.WithValue(ctx, peerSVIDKey{}, svid)

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ctx
	}
	// Copy before deleting: the incoming MD may be shared.
	stripped := md.Copy()
	stripped.Delete(MetadataKeyWIT)
	stripped.Delete(metadataKeyAuthorization)
	return metadata.NewIncomingContext(ctx, stripped)
}

// wrappedStream carries a replacement context, since grpc.ServerStream.Context()
// is fixed when the stream is created.
type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedStream) Context() context.Context { return w.ctx }

type peerSVIDKey struct{}

// PeerSVIDFromContext returns the verified WIT-SVID of the peer that made the RPC
// (in a streaming handler, from the stream's context). It returns false when the
// RPC was not intercepted.
func PeerSVIDFromContext(ctx context.Context) (*witsvid.SVID, bool) {
	svid, ok := ctx.Value(peerSVIDKey{}).(*witsvid.SVID)
	return svid, ok && svid != nil
}

// PeerIDFromContext returns the SPIFFE ID of the peer that made the RPC. It
// returns false when the RPC was not intercepted.
func PeerIDFromContext(ctx context.Context) (spiffeid.ID, bool) {
	svid, ok := PeerSVIDFromContext(ctx)
	if !ok {
		return spiffeid.ID{}, false
	}
	return svid.ID, true
}

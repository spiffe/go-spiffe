package withttp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// ErrInsecureTransport is the reason a request arriving without TLS is
// rejected; see WithTrustedTransport.
var ErrInsecureTransport = errors.New("refusing to authenticate over a non-TLS channel")

// ServerOption configures the server side of WIT authentication.
type ServerOption interface {
	configureServer(*serverConfig)
}

type serverConfig struct {
	trustedTransport bool
	onError          func(*http.Request, error)
}

type serverOption func(*serverConfig)

func (fn serverOption) configureServer(c *serverConfig) { fn(c) }

// WithErrorHandler registers a callback invoked with the reason a request was
// rejected, but not for a replay check the caller abandoned. Verification failures
// are *witwpt.Error with a Stage; authorization and channel failures are not.
func WithErrorHandler(handler func(r *http.Request, err error)) ServerOption {
	return serverOption(func(c *serverConfig) {
		c.onError = handler
	})
}

// Middleware returns a decorator that verifies each request's WIT-SVID and proof,
// authorizes the peer, and passes the request to the handler with the verified
// credential in its context and without the Workload-Identity-Token and
// Authorization headers. It fails if verifier, audience or authorizer is nil.
//
// A rejected request gets an empty body and a status by cause:
//   - 400: invalid WIT-SVID (workload-creds-02 §5.2 advises against 401 for it)
//   - 401 with a WPT challenge (wpt-02 §2.1): invalid proof, no credentials at
//     all, or a Txn-Token the proof cannot bind
//   - 403: authorizer refusal, or ErrInsecureTransport
//   - 503: replay cache failure
//   - 500: any other verification error
func Middleware(verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, opts ...ServerOption) (func(http.Handler) http.Handler, error) {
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

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			svid, status, err := authenticate(r, verifier, audience, authorizer, config)
			if err != nil {
				// A replay check the caller abandoned is not a rejection.
				abandoned := r.Context().Err() != nil && errors.Is(err, r.Context().Err())
				if config.onError != nil && !abandoned {
					config.onError(r, err)
				}
				if status == http.StatusUnauthorized {
					w.Header().Set("WWW-Authenticate", AuthScheme)
				}
				w.WriteHeader(status)
				return
			}
			next.ServeHTTP(w, forHandler(r, svid))
		})
	}, nil
}

// authenticate returns the verified peer, or the status to reject with and why.
func authenticate(r *http.Request, verifier *witwpt.Verifier, audience witwpt.AudienceMatcher,
	authorizer witwpt.Authorizer, config *serverConfig) (*witsvid.SVID, int, error) {
	// A plaintext request and one whose TLS ended upstream look the same here.
	if r.TLS == nil && !config.trustedTransport {
		return nil, http.StatusForbidden, wrapErr(ErrInsecureTransport)
	}

	// A caller presenting nothing is challenged, so it learns the scheme.
	if len(r.Header.Values(HeaderWIT)) == 0 && len(r.Header.Values(headerAuthorization)) == 0 {
		return nil, http.StatusUnauthorized, &witwpt.Error{
			Stage: witwpt.StageWIT,
			Err:   errors.New("no WIT-SVID or proof presented"),
		}
	}

	// wpt-02 §2: exactly one of each. Taking only the first field line would
	// parse a duplicated header differently than an intermediary that
	// comma-joins it, which is how header smuggling gets in.
	witToken, err := exactlyOne(r, HeaderWIT)
	if err != nil {
		return nil, http.StatusBadRequest, &witwpt.Error{Stage: witwpt.StageWIT, Err: err}
	}
	authorization, err := exactlyOne(r, headerAuthorization)
	if err != nil {
		return nil, http.StatusUnauthorized, &witwpt.Error{Stage: witwpt.StageProof, Err: err}
	}
	proofToken, err := wptCredential(authorization)
	if err != nil {
		return nil, http.StatusUnauthorized, &witwpt.Error{Stage: witwpt.StageProof, Err: err}
	}
	if len(r.Header.Values(headerTxnToken)) > 0 {
		return nil, http.StatusUnauthorized, &witwpt.Error{
			Stage: witwpt.StageProof,
			Err:   errors.New("binding a Txn-Token to the proof is not supported"),
		}
	}

	svid, err := verifier.Verify(r.Context(), witToken, proofToken, audience)
	if err != nil {
		return nil, verifyStatus(err), err
	}

	if err := authorizer(svid); err != nil {
		return nil, http.StatusForbidden,
			wrapErr(fmt.Errorf("peer %s is not authorized: %w", svid.ID, err))
	}
	return svid, 0, nil
}

func verifyStatus(err error) int {
	var verr *witwpt.Error
	if !errors.As(err, &verr) {
		return http.StatusInternalServerError
	}
	switch verr.Stage {
	case witwpt.StageWIT:
		return http.StatusBadRequest
	case witwpt.StageReplayCache:
		return http.StatusServiceUnavailable
	default:
		return http.StatusUnauthorized
	}
}

// exactlyOne returns the single value of a header, rejecting duplication. An
// absent header returns an empty string and no error, leaving witwpt to report
// the missing token.
func exactlyOne(r *http.Request, name string) (string, error) {
	values := r.Header.Values(name)
	switch len(values) {
	case 0:
		return "", nil
	case 1:
		return values[0], nil
	default:
		return "", fmt.Errorf("expected exactly one %s header, got %d", name, len(values))
	}
}

// wptCredential returns the token68 credential of a WPT-scheme Authorization
// value. An empty value returns an empty string, leaving witwpt to report it.
func wptCredential(authorization string) (string, error) {
	if authorization == "" {
		return "", nil
	}
	scheme, credential, _ := strings.Cut(authorization, " ")
	if !strings.EqualFold(scheme, AuthScheme) {
		return "", fmt.Errorf("authorization header does not use the %s scheme", AuthScheme)
	}
	credential = strings.TrimLeft(credential, " ")
	if credential == "" {
		return "", fmt.Errorf("authorization header has no %s credential", AuthScheme)
	}
	return credential, nil
}

// forHandler returns a copy of r carrying the peer in its context and without
// the tokens, so a handler that proxies onward cannot replay them by accident.
func forHandler(r *http.Request, svid *witsvid.SVID) *http.Request {
	out := r.Clone(context.WithValue(r.Context(), peerSVIDKey{}, svid))
	out.Header.Del(HeaderWIT)
	out.Header.Del(headerAuthorization)
	return out
}

type peerSVIDKey struct{}

// PeerSVIDFromContext returns the verified WIT-SVID of the peer that made the
// request. It returns false when the handler is not wrapped by Middleware.
func PeerSVIDFromContext(ctx context.Context) (*witsvid.SVID, bool) {
	svid, ok := ctx.Value(peerSVIDKey{}).(*witsvid.SVID)
	return svid, ok && svid != nil
}

// PeerIDFromContext returns the SPIFFE ID of the peer that made the request. It
// returns false when the handler is not wrapped by Middleware.
func PeerIDFromContext(ctx context.Context) (spiffeid.ID, bool) {
	svid, ok := PeerSVIDFromContext(ctx)
	if !ok {
		return spiffeid.ID{}, false
	}
	return svid.ID, true
}

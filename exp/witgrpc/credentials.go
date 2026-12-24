// Package witgrpc authenticates gRPC calls with WIT-SVIDs, using the Workload
// Proof Token protocol from exp/witwpt.
//
// A client passes NewPerRPCCredentials to grpc.WithPerRPCCredentials, which
// attaches the credential and a freshly minted proof to every call including
// streams. A server installs both interceptors from ServerInterceptors, which
// verify both tokens, authorize the peer, and place the verified credential in
// the handler's context, removing the tokens from its metadata.
//
// # gRPC carriage is not specified
//
// The WIMSE drafts define carriage for HTTP only; gRPC is mentioned nowhere. This
// package therefore maps the HTTP carriage onto metadata: the WIT-SVID under the
// lowercased "Workload-Identity-Token" header name, and the proof under
// "authorization" with the WPT scheme (draft-ietf-wimse-wpt-02 §2) -- the mapping
// an independent implementer reading the drafts would most likely choose. Until
// that is standardized, interoperability with a non-go-spiffe gRPC peer is not
// guaranteed.
//
// Because the proof occupies "authorization", these credentials cannot be
// combined with other per-RPC credentials that set it, such as OAuth. Set at dial
// time, the last one registered silently replaces the others' value; set as a
// call option, both values are sent and the server rejects the call.
//
// The WIT-SVID and its proof must travel over a server-authenticated TLS
// connection (draft-ietf-wimse-workload-creds-02 §9.5), such as the one
// spiffegrpc/grpccredentials provides.
package witgrpc

import (
	"context"
	"errors"
	"fmt"

	"github.com/spiffe/go-spiffe/v2/exp/svid/witsvid"
	"github.com/spiffe/go-spiffe/v2/exp/witwpt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	// MetadataKeyWIT carries the WIT-SVID's compact serialization. It is the
	// registered "Workload-Identity-Token" HTTP header name
	// (draft-ietf-wimse-workload-creds-02 §5.1.1) lowercased, since HTTP/2 forbids
	// uppercase header names and gRPC metadata keys are normalized to lowercase.
	MetadataKeyWIT = "workload-identity-token"

	// AuthScheme is the authentication scheme carrying the Workload Proof Token
	// in the authorization metadata, per draft-ietf-wimse-wpt-02 §2.
	AuthScheme = "WPT"
)

const (
	metadataKeyAuthorization = "authorization"

	// A proof for a call carrying a Transaction Token must bind it with tth
	// (wpt-02 §2), which Mint and Verify do not support.
	metadataKeyTxnToken = "txn-token"
)

var errTxnToken = errors.New("binding a Txn-Token to the proof is not supported")

// ClientOption configures the client side of WIT authentication.
type ClientOption interface {
	configureClient(*clientConfig)
}

type clientConfig struct {
	trustedTransport bool
}

// WithTrustedTransport allows sending or accepting tokens over a connection that
// does not report PrivacyAndIntegrity, such as a loopback hop to a TLS sidecar.
// Misuse cannot be detected. A Unix socket with credentials/local needs no option.
func WithTrustedTransport() interface {
	ClientOption
	ServerOption
} {
	return trustedTransportOption{}
}

type trustedTransportOption struct{}

func (trustedTransportOption) configureClient(c *clientConfig) { c.trustedTransport = true }
func (trustedTransportOption) configureServer(c *serverConfig) { c.trustedTransport = true }

// NewPerRPCCredentials returns credentials for grpc.WithPerRPCCredentials that
// attach the source's WIT-SVID and a freshly minted proof to every call, unary
// and streaming alike. It fails if source is nil.
func NewPerRPCCredentials(source witsvid.Source,
	opts ...ClientOption) (credentials.PerRPCCredentials, error) {
	if source == nil {
		return nil, wrapErr(errors.New("no WIT-SVID source provided"))
	}
	config := &clientConfig{}
	for _, opt := range opts {
		opt.configureClient(config)
	}
	return &perRPCCredentials{source: source, config: *config}, nil
}

type perRPCCredentials struct {
	source witsvid.Source
	config clientConfig
}

// GetRequestMetadata implements credentials.PerRPCCredentials, minting for the
// audience grpc-go computed. Errors are statuses: Unavailable when no proof could be
// produced, Unauthenticated for a non-private channel, Internal for a call it cannot bind.
func (c *perRPCCredentials) GetRequestMetadata(ctx context.Context,
	uri ...string) (map[string]string, error) {
	if len(uri) == 0 || uri[0] == "" {
		return nil, status.Error(codes.Internal, "witgrpc: no audience supplied for this call")
	}
	if md, ok := metadata.FromOutgoingContext(ctx); ok && len(md.Get(metadataKeyTxnToken)) > 0 {
		return nil, status.Error(codes.Internal, wrapErr(errTxnToken).Error())
	}

	// Checked before minting: grpc-go's own check passes a connection that
	// reports no security level.
	if !c.config.trustedTransport {
		info, ok := credentials.RequestInfoFromContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated,
				"witgrpc: no connection information for this call")
		}
		if err := requirePrivacy(info.AuthInfo); err != nil {
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
	}

	svid, err := c.source.GetWITSVID()
	if err != nil {
		return nil, status.Error(codes.Unavailable, wrapErr(err).Error())
	}

	proof, err := witwpt.Mint(svid, uri[0])
	if err != nil {
		return nil, status.Error(codes.Unavailable, wrapErr(err).Error())
	}

	return map[string]string{
		MetadataKeyWIT:           svid.Marshal(),
		metadataKeyAuthorization: AuthScheme + " " + proof,
	}, nil
}

// RequireTransportSecurity implements credentials.PerRPCCredentials. It makes
// grpc-go refuse insecure.NewCredentials() at dial time.
func (c *perRPCCredentials) RequireTransportSecurity() bool {
	return !c.config.trustedTransport
}

// ErrInsecureTransport is the reason, passed to the server's error handler, that
// an RPC over a connection not reporting PrivacyAndIntegrity was rejected.
var ErrInsecureTransport = errors.New("connection does not report privacy and integrity")

// requirePrivacy rejects a connection whose AuthInfo does not report
// PrivacyAndIntegrity. Unlike credentials.CheckSecurityLevel, it fails closed
// when no level is reported.
func requirePrivacy(authInfo credentials.AuthInfo) error {
	level := credentials.InvalidSecurityLevel
	if info, ok := authInfo.(interface {
		GetCommonAuthInfo() credentials.CommonAuthInfo
	}); ok {
		level = info.GetCommonAuthInfo().SecurityLevel
	}
	if level != credentials.PrivacyAndIntegrity {
		return wrapErr(fmt.Errorf("%w (auth info %T, security level %v)", ErrInsecureTransport,
			authInfo, level))
	}
	return nil
}

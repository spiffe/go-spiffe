package spiffetls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// Dial creates an mTLS connection using an X509-SVID obtained from the
// Workload API. The server is authenticated using X.509 bundles also obtained
// from the Workload API. The server is authorized using the given authorizer.
//
// This is the same as DialWithMode using the MTLSClient mode.
func Dial(ctx context.Context, network, addr string, authorizer tlsconfig.Authorizer, options ...DialOption) (net.Conn, error) {
	return DialWithMode(ctx, network, addr, MTLSClient(authorizer), options...)
}

// DialWithMode creates a TLS connection using the specified mode. The context
// bounds connecting and the TLS handshake. Once the connection is established,
// expiration of the context does not affect it.
func DialWithMode(ctx context.Context, network, addr string, mode DialMode, options ...DialOption) (_ net.Conn, err error) {
	m := mode.get()

	var sourceCloser io.Closer
	if !m.sourceUnneeded {
		source := m.source
		if source == nil {
			source, err = workloadapi.NewX509Source(ctx, m.options...)
			if err != nil {
				return nil, wrapSpiffetlsErr(fmt.Errorf("cannot create X.509 source: %w", err))
			}
			// Close source if there is a failure after this point
			defer func() {
				if err != nil {
					source.Close()
				}
			}()
			sourceCloser = source
		}
		m.bundle = source
		m.svid = source
	}

	opt := &dialConfig{}
	for _, option := range options {
		option.apply(opt)
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12} // MinVersion is also set by the Hook methods, but just in case...
	if opt.baseTLSConf != nil {
		tlsConfig = opt.baseTLSConf.Clone()
	}

	switch m.mode {
	case tlsClientMode:
		tlsconfig.HookTLSClientConfig(tlsConfig, m.bundle, m.authorizer)
	case mtlsClientMode:
		tlsconfig.HookMTLSClientConfig(tlsConfig, m.svid, m.bundle, m.authorizer, opt.tlsOptions...)
	case mtlsWebClientMode:
		tlsconfig.HookMTLSWebClientConfig(tlsConfig, m.svid, m.roots, opt.tlsOptions...)
	default:
		return nil, wrapSpiffetlsErr(fmt.Errorf("unknown client mode: %v", m.mode))
	}

	dialer := &tls.Dialer{
		NetDialer: opt.dialer,
		Config:    tlsConfig,
	}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, wrapSpiffetlsErr(fmt.Errorf("unable to dial: %w", err))
	}

	return &clientConn{
		Conn:         conn.(*tls.Conn),
		sourceCloser: sourceCloser,
	}, nil
}

type clientConn struct {
	*tls.Conn
	sourceCloser io.Closer
}

func (c *clientConn) Close() error {
	var group []error
	if c.sourceCloser != nil {
		group = append(group, c.sourceCloser.Close())
	}
	if err := c.Conn.Close(); err != nil {
		group = append(group, wrapSpiffetlsErr(fmt.Errorf("unable to close TLS connection: %w", err)))
	}
	return errors.Join(group...)
}

// PeerID returns the peer SPIFFE ID on the connection.
// Might read/write to the connection: set the deadlines appropriately.
func (c *clientConn) PeerID() (spiffeid.ID, error) {
	// The TLS handshake may not be completed until the first read,
	// but is required to populate the PeerCertificates.
	// Trigger it manually (like *tls.Conn.Read).
	if err := c.Handshake(); err != nil {
		return spiffeid.ID{}, wrapSpiffetlsErr(fmt.Errorf("unable to complete TLS handshake: %w", err))
	}
	return PeerIDFromConnectionState(c.ConnectionState())
}

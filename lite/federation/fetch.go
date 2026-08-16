package federation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"

	"github.com/spiffe/go-spiffe/lite/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/lite/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/lite/spiffeid"
	"github.com/spiffe/go-spiffe/lite/spiffetls/tlsconfig"
)

// FetchOption is an option used when dialing the bundle endpoint.
type FetchOption interface {
	apply(*fetchOptions) error
}

type fetchOptions struct {
	transport  *http.Transport
	authMethod authMethod
}

// WithSPIFFEAuth authenticates the bundle endpoint with SPIFFE authentication
// using the provided root store. It validates that the endpoint presents the
// expected SPIFFE ID. This option cannot be used in conjuntion with WithWebPKIRoots
// option.
func WithSPIFFEAuth(bundleSource x509bundle.Source, endpointID spiffeid.ID) FetchOption {
	return fetchOption(func(o *fetchOptions) error {
		if o.authMethod != authMethodDefault {
			return wrapFederationErr(errors.New("cannot use both SPIFFE and Web PKI authentication"))
		}
		o.transport.TLSClientConfig = tlsconfig.TLSClientConfig(bundleSource, tlsconfig.AuthorizeID(endpointID))
		o.authMethod = authMethodSPIFFE
		return nil
	})
}

// WithWebPKIRoots authenticates the bundle endpoint using Web PKI authentication
// using the provided X.509 root certificates instead of the system ones. This option
// cannot be used in conjuntion with WithSPIFFEAuth option.
func WithWebPKIRoots(rootCAs *x509.CertPool) FetchOption {
	return fetchOption(func(o *fetchOptions) error {
		if o.authMethod != authMethodDefault {
			return wrapFederationErr(errors.New("cannot use both SPIFFE and Web PKI authentication"))
		}
		o.transport.TLSClientConfig = &tls.Config{
			RootCAs:    rootCAs,
			MinVersion: tls.VersionTLS12,
		}
		o.authMethod = authMethodWebPKI
		return nil
	})
}

// FetchBundle retrieves a bundle from a bundle endpoint.
func FetchBundle(ctx context.Context, trustDomain spiffeid.TrustDomain, url string, option ...FetchOption) (*spiffebundle.Bundle, error) {
	opts := fetchOptions{
		transport: http.DefaultTransport.(*http.Transport).Clone(),
	}
	for _, o := range option {
		if err := o.apply(&opts); err != nil {
			return nil, err
		}
	}

	// The transport is created for this call only, so close its idle
	// connections when done. Otherwise every call would leave a keep-alive
	// connection open until it times out.
	defer opts.transport.CloseIdleConnections()

	var client = &http.Client{
		Transport: opts.transport,
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, wrapFederationErr(fmt.Errorf("could not create request: %w", err))
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, wrapFederationErr(fmt.Errorf("could not GET bundle: %w", err))
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, wrapFederationErr(fmt.Errorf("unexpected HTTP status: %d %s", response.StatusCode, http.StatusText(response.StatusCode)))
	}

	bundle, err := spiffebundle.Read(trustDomain, response.Body)
	if err != nil {
		return nil, wrapFederationErr(err)
	}

	return bundle, nil
}

func wrapFederationErr(err error) error {
	return fmt.Errorf("federation: %w", err)
}

type fetchOption func(*fetchOptions) error

func (fo fetchOption) apply(opts *fetchOptions) error {
	return fo(opts)
}

type authMethod int

const (
	authMethodDefault authMethod = iota
	authMethodSPIFFE
	authMethodWebPKI
)

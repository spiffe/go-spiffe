// Package mtls provides the interface for a source of both X509-SVIDs and
// X.509 bundles.
//
// The implementation lives in
// [github.com/spiffe/go-spiffe/lite/mtls].
// This package re-exports it so that existing importers of
// github.com/spiffe/go-spiffe/v2 continue to work unchanged. See that
// package for full documentation.
package mtls

import lite "github.com/spiffe/go-spiffe/lite/mtls"

// Type aliases. These must be aliases rather than definitions so that values
// cross the module boundary and interface satisfaction is preserved.
type (
	// Source is a source of both X509-SVIDs and X.509 bundles. A struct satisfying this interface can be used to establish mTLS connections.
	Source = lite.Source
)

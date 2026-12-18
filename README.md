#  go-spiffe (v2)

This library is a convenient Go library for working with [SPIFFE](https://spiffe.io/).

It leverages the [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md), providing high level functionality that includes:
* Establishing mutually authenticated TLS (__mTLS__) between workloads powered by SPIFFE.
* Obtaining and validating [X509-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) and [JWT-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md).
* Federating trust between trust domains using [SPIFFE bundles](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Trust_Domain_and_Bundle.md#3-spiffe-bundles).
* Bundle management.

## Documentation

See the [Go Package](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2) documentation.

## Which module should I use?

This repository hosts two Go modules:

| Module | Import path | Depends on |
| --- | --- | --- |
| Full | `github.com/spiffe/go-spiffe/v2` | gRPC, protobuf, go-jose |
| Lite | `github.com/spiffe/go-spiffe/lite` | go-jose |

`lite` holds the SPIFFE types and logic that need no gRPC. That is SPIFFE ID
and trust domain parsing, X.509/JWT/SPIFFE bundles, X509-SVIDs and JWT-SVIDs,
TLS config construction, federation, the `logger` package, the `mtls` source
interface, and the experimental WIT-SVID, WIT bundle and Workload Proof Token
packages under `exp`. Reach for it when your workload receives its identity
some way other than the Workload API, for example from files, and you would
rather not take on the gRPC dependency tree.

The `v2` module is the full library. It adds the [SPIFFE Workload
API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md)
client, `spiffetls`, the gRPC credentials helpers and the experimental
`brokerapi` client on top of `lite`, and re-exports every `lite` symbol at its
original `v2` import path. Existing code importing
`github.com/spiffe/go-spiffe/v2/...` needs no changes.

For the packages that `lite` provides, moving from `v2` to `lite` is an import
path rewrite, since the package layout is the same:

```
github.com/spiffe/go-spiffe/v2/spiffeid  ->  github.com/spiffe/go-spiffe/lite/spiffeid
```

## Quick Start

Prerequisites:
1. Running [SPIRE](https://spiffe.io/spire/) or another SPIFFE Workload API
   implementation.
2. `SPIFFE_ENDPOINT_SOCKET` environment variable set to address of the Workload
   API (e.g. `unix:///tmp/agent.sock`). Alternatively the socket address can be
   provided programatically.

To create an mTLS server:

```go
listener, err := spiffetls.Listen(ctx, "tcp", "127.0.0.1:8443", tlsconfig.AuthorizeAny())
```

To dial an mTLS server:

```go
conn, err := spiffetls.Dial(ctx, "tcp", "127.0.0.1:8443", tlsconfig.AuthorizeAny())
```

The client and server obtain
[X509-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)
and X.509 bundles from the [SPIFFE Workload
API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md).
The X509-SVIDs are presented by each peer and authenticated against the X.509
bundles. Both sides continue to be updated with X509-SVIDs and X.509 bundles
streamed from the Workload API (e.g. secret rotation).

## Examples

The [examples](./examples) directory contains rich examples for a variety of circumstances.

## Development

Changes need nothing beyond `make lint` and `make test`, which cover both
modules.

The `alias.go` files that re-export the `lite` packages in the `v2` module are
generated, and CI fails when they are stale. They are generated from the `lite`
version that the root `go.mod` requires. Once that is a released version, a
change to the `lite` API does not touch them, and they change in the pull
request that bumps the requirement after a `lite` release. Until the first
`lite` release the root `go.mod` replaces `lite` with the `lite/` directory, so
a change to the `lite` API needs `make sync` in the same pull request.

Code in the `v2` module can only use the `lite` API of the version that the
root `go.mod` requires. `make test` resolves `lite` from disk through `go.work`
and passes with newer API. The build outside the workspace
(`GOWORK=off go build ./...`), which CI runs, fails.

One module cannot import the other's `internal/` packages, so a few internal
helpers exist in both, under `internal/` and under `lite/internal/` (`pemutil`,
`x509util`, `slogutil` and part of `test`). Nothing keeps the two copies the
same. A fix to one of them usually belongs in the other too.

The `lite` module is released before the `v2` module, because the root `go.mod`
has to require a `lite` tag that already exists. Tag `lite/vX.Y.Z`, bump the
`lite` requirement in the root `go.mod`, run `make sync`, and then tag the `v2`
module. The comment at the top of `go.work` has the full steps.

## Supported Go Versions

This library tracks the minimum officially supported Go version (i.e. N-1). The
only exception to this policy will be in response to a security issue affecting
a dependency that forces a premature upgrade. This action is expected to be rare, 
will not be taken lightly, and not until reasonable efforts to mitigate the
security issue while maintaining this policy are pursued.

## Reporting Security Vulnerabilities

Please see the [security policy](./SECURITY.md) for how to report a vulnerability or a potential vulnerability in go-spiffe.

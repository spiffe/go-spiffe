# Authenticating HTTP requests with WIT-SVIDs

This example shows how to use the go-spiffe library to authenticate an HTTP client to a server using WIT-SVIDs obtained from the SPIFFE Workload API.

A WIT-SVID is not a bearer token. It names a public key in its `cnf.jwk` claim, and a workload presenting one must prove it holds the matching private key. This example uses the Workload Proof Token (WPT) protocol to do that: the client mints a short-lived second token per request, signed with the confirmation key and bound both to the credential and to the request target.

> **Note:** the packages used here live under `exp/` and are subject to breaking changes.

The scenario goes like this:
1. The server starts listening for HTTPS connections.
2. The client sends a `GET` request. Its transport attaches the WIT-SVID and a freshly minted proof.
3. The server validates the WIT-SVID against its trust bundle, verifies the proof against the key that credential names, and authorizes the SPIFFE ID.
4. The handler runs and greets the authenticated client by its SPIFFE ID.
5. The client logs the response.

Note the split of responsibilities: **TLS is the channel, not the credential.** The X.509-SVID machinery authenticates the *server* to the client and keeps the exchange confidential. The client is not authenticated at the TLS layer at all — its WIT-SVID does that, at the application layer.

## Attaching the credential
The **client workload** wraps its transport with [withttp.NewRoundTripper](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/withttp#NewRoundTripper):
```go
	roundTripper, err := withttp.NewRoundTripper(witSource, transport)
	if err != nil {
		return fmt.Errorf("unable to create round tripper: %w", err)
	}
	client := &http.Client{Transport: roundTripper}
```
Where:
- witSource is a [workloadapi.WITSource](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/workloadapi#WITSource), which supplies the WIT-SVID and its private key.
- transport is the client's own `*http.Transport`, carrying the TLS configuration from [tlsconfig.TLSClientConfig](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig#TLSClientConfig). Passing the base transport rather than a `*tls.Config` keeps the TLS channel yours: `withttp` forms no opinion about timeouts, proxies, or pooling, and you can compose it with your own tracing or retry transport. Pass `nil` to use `http.DefaultTransport`.

A fresh proof is minted for every request, with the request's target URI as its audience (the `Host` you set on the request, if any, rather than the address dialed). Nothing in the client names a header or computes a hash.

A redirect to another origin is followed without the credential, the way `net/http` drops `Authorization` on such a redirect: the caller never chose that host.

The WIT-SVID travels in the `Workload-Identity-Token` header and the proof in `Authorization: WPT <proof>` (`wpt-02` §2). Because the proof occupies `Authorization`, a request cannot also carry a bearer or Basic credential: the round tripper refuses a request that already has an `Authorization` header or userinfo in its URL, rather than silently dropping it.

Requests over plain `http` are refused rather than sent, because both drafts require the credential to travel over a server-authenticated TLS connection. See "TLS terminated upstream" below for the escape hatch.

## Verifying the credential
The **server workload** builds a verifier once, then wraps its handler with [withttp.Middleware](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/withttp#Middleware):
```go
	verifier, err := witwpt.NewVerifier(witSource, witwpt.WithReplayCache(witwpt.NewMemoryReplayCache()))
	if err != nil {
		return fmt.Errorf("unable to create verifier: %w", err)
	}

	audience, err := witwpt.AcceptAudience(serverURI)
	if err != nil {
		return fmt.Errorf("invalid audience: %w", err)
	}

	middleware, err := withttp.Middleware(
		verifier,
		audience,
		witwpt.AuthorizeID(clientID),
		withttp.WithErrorHandler(func(r *http.Request, err error) {
			log.Printf("rejected %s %s: %v", r.Method, r.URL.Path, err)
		}),
	)
	if err != nil {
		return fmt.Errorf("unable to create middleware: %w", err)
	}
	handler := middleware(http.HandlerFunc(index))
```
Where:
- verifier holds the protocol settings. Build it once at startup: every listener handed the same verifier shares one replay cache, which is what you want in a process serving more than one endpoint.
- [witwpt.WithReplayCache](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#WithReplayCache) rejects a proof whose `jti` has already been seen. It is opt-in, and `NewMemoryReplayCache` protects a **single process only** — a deployment running several replicas needs a shared store to reject a proof replayed to a different replica. Implement [witwpt.ReplayCache](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#ReplayCache) over one; a Redis `SET NX EX` maps onto it directly.
- [witwpt.AcceptAudience](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AcceptAudience) states which target URIs this service answers to. There is no safe default, so `Middleware` fails if it is nil, and a value that is not an absolute http(s) URI is an error at startup. Comparison is under normalization, so one value covers every route, and an explicit `:443` or a trailing slash still matches. [witwpt.AcceptTargetURI](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AcceptTargetURI) also binds the path, for a service not behind a path-rewriting proxy.
- clientID, with [witwpt.AuthorizeID](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AuthorizeID), accepts only a peer whose WIT-SVID has that SPIFFE ID. A `tlsconfig.Authorizer` does not fit here, since it receives certificates, but any [spiffeid.Matcher](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/spiffeid#Matcher) does, through [witwpt.AdaptMatcher](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AdaptMatcher).
- [withttp.WithErrorHandler](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/withttp#WithErrorHandler) is how you see *why* a request was refused. The caller is told only that it was refused.

Inside the handler, the verified peer is available from the request context:
```go
	id, ok := withttp.PeerIDFromContext(r.Context())
```
[withttp.PeerSVIDFromContext](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/withttp#PeerSVIDFromContext) returns the whole credential, including any claims the issuer put on it.

## Rejections
A rejected request gets an empty body and a status that depends on what failed:

| Failure | Status |
|---|---|
| No credentials at all | `401 Unauthorized` with `WWW-Authenticate: WPT`, so the caller learns the scheme |
| The WIT-SVID is missing or invalid | `400 Bad Request` (`workload-creds-02` §5.2 advises against `401` for it) |
| The proof is missing, invalid, or replayed, or the request carries a `Txn-Token` | `401 Unauthorized` with `WWW-Authenticate: WPT` (`wpt-02` §2.1) |
| The authorizer refuses the peer, or the channel is not TLS (`withttp.ErrInsecureTransport`) | `403 Forbidden` |
| The replay cache fails | `503 Service Unavailable`, since the caller's credentials may be fine |

The detail goes to your error handler instead, and verification failures carry a machine-readable stage:
```go
	var verr *witwpt.Error
	if errors.As(err, &verr) {
		metrics.Inc("wit_auth_rejected", verr.Stage.String())  // "wit", "proof", "replay", or "replay_cache"
	}
```

## Choosing the audience behind a proxy
The audience comes from configuration, never from the request. `wpt-02` §3.1.7 says a validator "MUST NOT use untrusted information obtained from the request", such as `Host`: otherwise service A, having received your credential and proof, could replay both to service B with `Host` set to A's name, and B would accept them.

**Behind a reverse proxy, configure the audience the client dials.** If clients reach you at `https://api.example.org` but the proxy forwards to `https://backend.internal:8443`, the proof's audience is the *former*, so that is what the backend must expect:
```go
	audience, err := witwpt.AcceptAudience("https://api.example.org")
```
Pass several values if the service is reachable under more than one name. A mismatch names both the expected and received values in the error handler, so this is diagnosable from a log line.

Note the proxy topology in [`examples/spiffe-jwt-using-proxy`](../spiffe-jwt-using-proxy) needs no change on this front: that proxy opens a *fresh* TLS connection to its backend, so the backend still sees TLS.

## TLS terminated upstream
The server cannot tell plaintext apart from TLS-terminated-by-a-sidecar: both arrive with `r.TLS == nil`. So the default is to reject, and a mesh operator asserts otherwise explicitly:
```go
	middleware, err := withttp.Middleware(verifier, audience, authorizer, withttp.WithTrustedTransport())
```
The same option exists on the client for a plaintext loopback hop to a sidecar. The library cannot detect its misuse, so it is named for the precondition you are asserting rather than for the check it skips.

## Building
To build the client workload:
```bash
cd examples/spiffe-wit-http/client
go build
```

To build the server workload:
```bash
cd examples/spiffe-wit-http/server
go build
```

## Running
Unlike the other examples here, this one needs a SPIFFE Workload API implementation that serves the `FetchWITSVID` and `FetchWITBundles` RPCs. Running it requires:
- A Workload API implementation serving §7 of the [SPIFFE Workload API specification](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) (the WIT-SVID profile), reachable at `unix:///tmp/agent.sock`.
- Registration entries for `spiffe://example.org/server` and `spiffe://example.org/client`, with the client entry configured to be issued a WIT-SVID.
- The trust domain `example.org`, and the trust bundle carrying a WIT authority so the server can validate the client's credential.

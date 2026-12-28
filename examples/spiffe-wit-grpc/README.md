# Authenticating gRPC calls with WIT-SVIDs

This example shows how to use the go-spiffe library to authenticate a gRPC client to a server using WIT-SVIDs obtained from the SPIFFE Workload API.

A WIT-SVID is not a bearer token. It names a public key in its `cnf.jwk` claim, and a workload presenting one must prove it holds the matching private key. This example uses the Workload Proof Token (WPT) protocol to do that: the client mints a short-lived second token per call, signed with the confirmation key and bound both to the credential and to the call target.

> **Note:** the packages used here live under `exp/` and are subject to breaking changes.

> **gRPC carriage is not standardized.** The WIMSE drafts specify how a WIT-SVID travels over HTTP and say nothing about gRPC. go-spiffe maps the HTTP carriage onto metadata: the WIT-SVID under `workload-identity-token`, the lowercased header name, and the proof under `authorization` as `WPT <proof>`, the scheme `wpt-02` uses for HTTP. That is the mapping an independent implementer would most likely choose. Until that is blessed, interoperability with a non-go-spiffe gRPC peer is not guaranteed.

The scenario goes like this:
1. The server starts listening for TLS gRPC connections.
2. The client calls `SayHello`. Its per-RPC credentials attach the WIT-SVID and a freshly minted proof.
3. The server validates the WIT-SVID against its trust bundle, verifies the proof against the key that credential names, and authorizes the SPIFFE ID.
4. The handler runs and greets the authenticated client by its SPIFFE ID.

Note the split: **TLS is the channel, not the credential.** The X.509-SVID machinery authenticates the *server* to the client. The client is not authenticated at the TLS layer at all — unlike [`examples/spiffe-grpc`](../spiffe-grpc), which uses mTLS — because its WIT-SVID does that at the application layer.

## Attaching the credential
The **client workload** adds per-RPC credentials to its dial options:
```go
	witCreds, err := witgrpc.NewPerRPCCredentials(witSource)
	if err != nil {
		return fmt.Errorf("unable to create WIT credentials: %w", err)
	}
	conn, err := grpc.NewClient("dns:///localhost:50051",
		grpc.WithTransportCredentials(
			grpccredentials.TLSClientCredentials(source, tlsconfig.AuthorizeID(serverID)),
		),
		grpc.WithPerRPCCredentials(witCreds),
	)
```
[witgrpc.NewPerRPCCredentials](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witgrpc#NewPerRPCCredentials) implements `credentials.PerRPCCredentials`, so gRPC applies it to **every** call, including streams, with no per-call code. A fresh proof is minted for each one.

Because the proof occupies `authorization` metadata, these credentials cannot be combined with other per-RPC credentials that set it, such as OAuth. Set at dial time, the last one registered silently replaces the others' value. Set as a call option, both values are sent and the server rejects the call. For the same reason, a call carrying `txn-token` metadata is refused, since the proof cannot bind a transaction token.

The proof's audience needs no computation on the client: gRPC already hands `GetRequestMetadata` an audience string of the form `https://host/service`: the call's target URI up to the method name, which grpc-go leaves out.

## Verifying the credential
The **server workload** builds a verifier once and installs both interceptors from one constructor:
```go
	verifier, err := witwpt.NewVerifier(witSource, witwpt.WithReplayCache(witwpt.NewMemoryReplayCache()))
	if err != nil {
		return fmt.Errorf("unable to create verifier: %w", err)
	}

	audience, err := witwpt.AcceptAudience(serverAudience)
	if err != nil {
		return fmt.Errorf("invalid audience: %w", err)
	}
	authorizer := witwpt.AuthorizeID(clientID)

	unary, stream, err := witgrpc.ServerInterceptors(verifier, audience, authorizer, onError)
	if err != nil {
		return fmt.Errorf("unable to create interceptors: %w", err)
	}
	server := grpc.NewServer(
		grpc.Creds(grpccredentials.TLSServerCredentials(source)),
		grpc.UnaryInterceptor(unary),
		grpc.StreamInterceptor(stream),
	)
```
Where:
- verifier holds the protocol settings. [witwpt.WithReplayCache](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#WithReplayCache) rejects a proof whose `jti` has already been seen. It is opt-in, and without it a proof can be replayed until it expires. `NewMemoryReplayCache` protects a **single process only**: replicas need a shared store, behind [witwpt.ReplayCache](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#ReplayCache), to reject a proof replayed to another replica.
- [witwpt.AcceptAudience](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AcceptAudience) is the authority clients dial, including the port, taken from configuration rather than from `:authority` (`wpt-02` §3.1.7). There is no safe default, so the interceptors fail if it is nil, and a value that is not an absolute http(s) URI is an error at startup. Normalization discards the service path, so one value covers every service and method.
- authorizer accepts only a peer whose WIT-SVID has the expected SPIFFE ID. Any [spiffeid.Matcher](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/spiffeid#Matcher) works through [witwpt.AdaptMatcher](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AdaptMatcher).

**What one audience covers.** A proof is accepted by every server that answers to the same scheme and authority, whatever its service path. Two servers sharing an authority, such as replicas behind one name or servers on Unix sockets (gRPC uses `localhost` as their authority), accept each other's proofs. Give servers distinct authorities when they must not, and give replicas a shared replay cache so a proof cannot be replayed to another one. [witwpt.AcceptTargetURI](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witwpt#AcceptTargetURI) also binds the service path, for a server that hosts a single service.

Inside a handler, the verified peer comes from the context:
```go
	id, ok := witgrpc.PeerIDFromContext(ctx)
```
In a **streaming** handler, pass `stream.Context()` instead. [witgrpc.PeerSVIDFromContext](https://pkg.go.dev/github.com/spiffe/go-spiffe/v2/exp/witgrpc#PeerSVIDFromContext) returns the whole credential, including issuer-supplied claims.

## Status codes
| Situation | Code |
|---|---|
| Credential or proof missing, malformed, expired, or not bound, `txn-token` metadata present, or the channel not private (`witgrpc.ErrInsecureTransport`) | `codes.Unauthenticated` |
| Replay cache failed | `codes.Unavailable` |
| Verified, but the authorizer refused | `codes.PermissionDenied` |

None carries detail, and authentication failures are kept apart from authorization ones. The split matches grpc-go's own use of `Unauthenticated` when per-RPC credentials fail its transport check. A call the client canceled returns `Canceled`, and one whose deadline passed returns `DeadlineExceeded`. The error handler still sees why a call was rejected, unless the rejection was the replay check failing because the client's own cancellation or deadline ended it. The reason for a rejection goes to your error handler:
```go
	witgrpc.WithErrorHandler(func(ctx context.Context, fullMethod string, err error) {
		var verr *witwpt.Error
		if errors.As(err, &verr) {
			metrics.Inc("wit_auth_rejected", verr.Stage.String())  // "wit", "proof", "replay", or "replay_cache"
		} else {
			metrics.Inc("wit_auth_rejected", "other")  // authorizer refusal or channel not private
		}
	})
```

On the client, a credential that cannot be obtained or a proof that cannot be minted fails the call with `Unavailable`, which a client may retry, a connection that is not private fails it with `Unauthenticated`, and a call carrying `txn-token` metadata, or with no audience, fails with `Internal` before anything is minted.

## Every method needs a credential
Both interceptors apply to every method on the server, including the gRPC health and reflection services. A Kubernetes gRPC probe, which carries no WIT-SVID, is rejected. Serve those services from a separate `grpc.Server`, or wrap the interceptors so they skip those methods.

## Streams are authenticated once, at open
The stream interceptor verifies when the stream is created, not per message, so a long-lived stream outlives its proof's expiry. That is inherent to the WPT, which binds a request and defines no stream semantics. If you need continuing proof on a long stream, re-establish it.

Note also that a rejection surfaces on the stream's **first use** rather than at construction — opening the stream returns without error, and the first `Recv` returns `Unauthenticated`.

## Transport security
Both drafts require the credential to travel over a server-authenticated TLS connection. The checks here enforce only the confidentiality half: they require the connection to report `PrivacyAndIntegrity`, which a Unix socket dialed with `local.NewCredentials()` does without TLS. Authenticating the server is the client transport's job, such as `grpccredentials.TLSClientCredentials` with `tlsconfig.AuthorizeID`, as in the example. What counts as private depends on how you dial:

| Client dial credential | gRPC security level | Tokens attach? |
|---|---|---|
| `insecure.NewCredentials()` | rejected at dial time | no |
| `local.NewCredentials()` over **UDS** | `PrivacyAndIntegrity` | **yes, no option needed** |
| `local.NewCredentials()` over **loopback TCP** | `NoSecurity` | no |
| SPIFFE or any real TLS credentials | `PrivacyAndIntegrity` | yes |

So a workload talking to a sidecar over a **Unix socket already works** with no extra configuration: grpc-go grades UDS as private. The gap is the loopback-TCP sidecar — `127.0.0.1:15001`, the common Envoy shape — which grpc-go grades as `NoSecurity`. That is what the opt-out covers, and it is needed on **both** ends:
```go
	// client
	witgrpc.NewPerRPCCredentials(witSource, witgrpc.WithTrustedTransport())

	// server
	witgrpc.ServerInterceptors(verifier, audience, authorizer, witgrpc.WithTrustedTransport())
```
Without the option, `insecure.NewCredentials()` is refused on both sides, which is the misconfiguration worth catching.

Neither side relies on grpc-go's `credentials.CheckSecurityLevel`, which passes a connection whose `AuthInfo` reports no security level. The client checks the connection before fetching or minting anything, and the server checks it before reading the tokens. Both require the `AuthInfo` to report `PrivacyAndIntegrity`, and refuse one that reports nothing.

## Building
To build the client workload:
```bash
cd examples/spiffe-wit-grpc/client
go build
```

To build the server workload:
```bash
cd examples/spiffe-wit-grpc/server
go build
```

## Running
This example needs a SPIFFE Workload API implementation that serves the `FetchWITSVID` and `FetchWITBundles` RPCs. Running it requires:
- A Workload API implementation serving §7 of the [SPIFFE Workload API specification](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) (the WIT-SVID profile), reachable at `unix:///tmp/agent.sock`.
- Registration entries for `spiffe://example.org/server` and `spiffe://example.org/client`, **both** issued an X.509-SVID and a WIT-SVID. Each side only needs some of them, but `workloadapi.NewX509Source` and `workloadapi.NewWITSource` each wait for the workload's own SVID before returning.
- The trust domain `example.org`, and the trust bundle carrying a WIT authority so the server can validate the client's credential.

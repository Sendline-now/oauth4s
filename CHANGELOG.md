# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- ZIO 2.2.0, jsoniter-scala 2.46.0.

## [3.1.0] - 2026-12-31

Binary compatible with 3.0.0.

### Added

- `oauth4s-ox`, a fifth runtime. On [ox](https://ox.softwaremill.com) a call inside a `supervised` scope returns its
  result. Needs JDK 21. See [ox](docs/runtimes.md#ox).

### Changed

- bridge4s 1.0.1. A token renewal is started with its `startDetached`.

## [3.0.0] - 2026-12-31

Not binary compatible with 2.x: recompile. A service that only calls the client needs no edit. See
[Upgrading from 2.x to 3.0.0](COMPATIBILITY.md#upgrading-from-2x-to-300).

### Changed

- The effects of all runtimes come from [bridge4s](https://github.com/Sendline-now/bridge4s) 1.0.0. `oauth4s.Effect` is `bridge4s.AsyncEffect`.
- sttp client 4.2.0 and cats-effect 3.7.2. The build uses sbt 2.1.4.

## [2.0.2] - 2026-12-20

Binary compatible with 2.0.0 and 2.0.1, which MiMa checks.

### Changed

- `JdkHttpClient()` builds its `java.net.http.HttpClient` without a thread pool of its own, so an answer no longer
  passes through an executor thread on its way back. A token request takes less time for it; the numbers are in
  [BENCHMARKS.md](BENCHMARKS.md). A client you pass to `JdkHttpClient.from` is used as it is.

## [2.0.1] - 2026-12-19

Binary compatible with 2.0.0, which MiMa checks.

### Changed

- sttp client 4.1.6 and ZIO 2.1.28. The build uses sbt 2.1.3.
- Releases are published from a `v*` tag by GitHub Actions.

## [2.0.0] - 2026-12-14

Not source compatible with 1.x in places; [COMPATIBILITY.md](COMPATIBILITY.md#upgrading-from-101-to-200) has the
migration. A service that calls `authorize`, `login` and catches `OAuth4sException` compiles as it is.

### Security

- The subject of a UserInfo response is compared with the ID token's. 1.x returned the profile of whoever the endpoint
  answered about.
- An ID token must have `sub` and `iat`, may not name untrusted audiences, and is accepted only with the algorithms the
  provider's metadata announces. A flow that lost its nonce is refused.
- The `state` is checked before an `error` of the callback is believed. Doubled and undecodable parameters are refused,
  and `iss` is required from a server that announces it.
- Tokens, codes, secrets, `state`, requests, responses, JWTs and profiles are masked in `toString`. Error messages no
  longer repeat a server's description, a body or a URL's query.
- The HTTP adapters follow no redirects, read at most one mebibyte and give up after thirty seconds.
- Apple's email is read from the ID token only, not from the form that passes through the browser.
- The recipe that kept flows in a map keyed by `state` did not bind a flow to a browser. It is replaced by `FlowSeal`.
- The documentation no longer suggests linking accounts by a verified email.

### Added

- `FlowSeal`, an encrypted and dated `AuthorizationFlow` for a cookie, and `AuthorizationFlow.withAttribute`.
- `Login.identity` and `OidcTokens.identity`: the issuer and the subject, the key to store an account under.
- `TokenSource.persisted`, which saves a renewed token before anyone receives it.
- `JwtValidation.accessToken` for RFC 9068, `withType`, `withRequired` and `withIssuerCheck`; `UnverifiedJwt`.
- `Microsoft.Tenant`, with `Tenant.named` to look up the id of a domain.
- `OAuthClientConfig.withRequiredIssuer`, `OidcConfig.trustingAudiences`, `TokenResponse.bearer` and `toJsonWith`,
  `OAuthError.details`, and a common `OAuth4sError` for both families of errors.
- Repeated parameters, such as several `resource`, and parameters for `clientCredentials`.
- `TestIssuer.accessToken` in the testkit.

### Changed

- `TokenSource` and the remote `JwksSource` send one request for callers that arrive together, also when the caller that
  started it is cancelled. `Effect` has a new abstract method for it, `background`.
- A token that cannot be renewed is served until it expires, a token still held is served when renewing it early fails,
  and the leeway is at most a fifth of the token's lifetime.
- `invalidate` takes the token that was refused.
- Discovery falls back to the second document only when the first is absent, not when it is wrong.
- `Scope.parse` divides at whitespace only, unless it is given a separator.
- `withParameter` replaces an earlier value, and the parameters the client sets itself are refused.
- A key set keeps its compiled keys, and a token is parsed once.
- A server's times and field types that make no sense are an error value instead of an exception.
- `Http4sHttpClient` takes a `timeout` and needs a `Temporal`. It does not wait for the connection to give in: ember
  finishes cancelling a stalled response only when the server closes it.

### Compatibility

- The tests run on Java 17, and on 21 for `oauth4s-rapid`, not only on the JDK that builds the project.

## [1.0.1] - 2026-12-03

Binary compatible with 1.0.0: MiMa checks every module against it and finds nothing. Nothing changed in the code.

### Changed

- rapid 2.10.0, jsoniter-scala 2.45.0.

## [1.0.0] - 2026-12-01

The first stable release. From here on MiMa holds every module but `oauth4s-kyo` to binary compatibility within the
major version; [COMPATIBILITY.md](COMPATIBILITY.md#upgrading-from-011-to-100) has the migration from 0.1.1.

### Changed

- `TokenResponse`, `ServerMetadata`, `Introspection`, `DeviceAuthorization`, `AuthorizationFlow`, `HttpRequest`, `Jwk`
  and `UserProfile` are final classes with a private constructor instead of case classes, like the configuration
  types. Each is built from its required fields and has a `with…` method per field, so a field a later release adds
  is not a binary break. They still compare by value.
- `JdkHttpClient` sends with `sendAsync`; on cats-effect, ZIO and Kyo a request in flight no longer holds a thread.
- `toString` of `AuthorizationFlow` no longer prints the PKCE verifier. (The state stayed visible in the `url` it prints
  until 2.0.0.)
- sbt 2.1.2, rapid 2.9.13, sttp client4 4.1.4.

### Added

- `Effect.fromCompletableFuture`, with a default that waits in `blocking`, overridden by the cats-effect, ZIO and Kyo
  runtimes to suspend the fiber instead.

### Compatibility

- `oauth4s-kyo` stays outside the binary compatibility promise until Kyo 1.0.0 is final.

## [0.1.1] - 2026-11-21

Binary compatible with 0.1.0. Everything below comes from wiring 0.1.0 into a real backend.

### Added

- `OAuth4sException`, the common parent of `OAuthException` and `JwtException`. A refused ID token raised from
  `Provider.login` or `OidcClient.complete` is now caught by the same handler as a refused grant. The README lists what
  each raises.
- `AuthorizationFlow.toFields` and `AuthorizationFlow.fromFields`, to keep a flow in a session, a key store or a cookie
  between `authorize` and the callback.
- `ClientId.parse` and `ClientSecret.parse`, which give `None` for an empty value from the environment instead of
  throwing.
- `StubHttpClient.routesBy`, a stub routed by a partial function that runs as each request arrives.
- A README table of what each provider's `UserProfile` carries: which `id` to key accounts by, whether there is an
  email, and whether the provider vouches for it.

### Changed

- The message of `OAuthError.MissingField` no longer says "from the response", since stored flow fields report it
  too.

## [0.1.0] - 2026-11-21

The first release.

### Added

- `oauth4s-core`: the OAuth 2.0 / 2.1 client, with no dependencies.
  - `OAuthClient[F]`: the authorization code flow with PKCE, `state`, the issuer check of RFC 9207 and an optional
    `nonce`; the client credentials and refresh grants; the device authorization grant of RFC 8628 with polling; token
    revocation of RFC 7009; introspection of RFC 7662; `requestToken` for any other grant; `resource` for a protected
    JSON resource.
  - Typed protocol values (`ClientId`, `ClientSecret`, `RedirectUri`, `Endpoint`, `Issuer`, `AccessToken`,
    `RefreshToken`, `IdToken`, `AuthorizationCode`, `State`, `Nonce`, `CodeVerifier`, `CodeChallenge`, `Scope`), with an
    `Endpoint` that is `https` or loopback by construction.
  - `ClientAuthentication`: `Public`, `SecretBasic`, `SecretPost` and `SecretMinted`.
  - `OAuthClientConfig`, `Endpoints` and `AuthorizationOptions` as builders, including the scope separator, forwarded
    callback parameters and a token response adapter for providers that deviate from the RFC.
  - Discovery per RFC 8414 with the OpenID configuration as a fallback, and the issuer of the document checked.
  - `TokenSource`: a cached token for client credentials or for a refresh token.
  - `OAuthError` with `ErrorCode`, and `OAuthException` that carries it; error documents are read whatever their HTTP
    status and in Facebook's and Instagram's shapes.
  - The three SPIs: `Effect[F]` (with an instance for `scala.util.Try`), `HttpClient[F]` and `JsonCodec` (with a
    built-in, dependency-free default), plus `JsonDecoder[A]` for the application's own types.
- `oauth4s-jwt`: JWT parsing, verification (RS, PS, ES and HS families, an algorithm allow-list, `exp`, `nbf`, `iss`,
  `aud`, custom checks) and signing; JWK and JWKS; `JwksSource` with a cached remote source that refetches on an
  unknown key id; PKCS#8 PEM private keys.
- `oauth4s-oidc`: `OidcClient[F]` — discovery, `openid` and nonce on authorization, ID token validation including
  `azp` and `at_hash`, UserInfo, RP-initiated logout.
- `oauth4s-providers`: Google, Microsoft, Apple, Facebook, Instagram, Strava, VK ID and X behind one `Provider[F]`
  interface, with a normalized `UserProfile`; `Provider.oauth` and `Provider.oidc` for a provider of your own.
- `oauth4s-cats`, `oauth4s-zio`, `oauth4s-kyo`, `oauth4s-rapid`: `Effect[F]` for each runtime.
- `oauth4s-http-jdk`, `oauth4s-http4s`, `oauth4s-sttp`: `HttpClient[F]` on each client.
- `oauth4s-circe`, `oauth4s-zio-json`, `oauth4s-jsoniter`: `JsonCodec`, a bridge from the library's decoders to
  `JsonDecoder`, and the library's codecs for `Json` and `TokenResponse`.
- `oauth4s-testkit`: `StubHttpClient`, `TestIssuer` and `FakeAuthorizationServer`, a loopback authorization server with
  discovery, PKCE verification, refresh token rotation, the device flow and signed ID tokens.
- A conformance suite per SPI that every runtime, JSON codec and HTTP client is tested against; an `it` module that
  runs an OpenID Connect login over real HTTP on the next Scala release, compiles every Scala block of the README and
  the recipes, and runs the recipes; examples for cats-effect, ZIO, `Try` and the providers; JMH benchmarks of parsing
  and ID token verification.

[3.0.0]: https://github.com/sendline-now/oauth4s/releases/tag/v3.0.0
[2.0.2]: https://github.com/sendline-now/oauth4s/releases/tag/v2.0.2
[2.0.1]: https://github.com/sendline-now/oauth4s/releases/tag/v2.0.1
[2.0.0]: https://github.com/sendline-now/oauth4s/releases/tag/v2.0.0
[1.0.1]: https://github.com/sendline-now/oauth4s/releases/tag/v1.0.1
[1.0.0]: https://github.com/sendline-now/oauth4s/releases/tag/v1.0.0
[0.1.1]: https://github.com/sendline-now/oauth4s/releases/tag/v0.1.1
[0.1.0]: https://github.com/sendline-now/oauth4s/releases/tag/v0.1.0

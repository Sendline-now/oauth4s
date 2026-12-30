# Compatibility

[← back to the README](README.md)

* [What the artifacts promise](#what-the-artifacts-promise)
* [Upgrading from 2.x to 3.0.0](#upgrading-from-2x-to-300)
* [Upgrading from 1.0.1 to 2.0.0](#upgrading-from-101-to-200)
* [Upgrading from 1.0.0 to 1.0.1](#upgrading-from-100-to-101)
* [Upgrading from 0.1.1 to 1.0.0](#upgrading-from-011-to-100)
* [What it is built and tested against](#what-it-is-built-and-tested-against)
* [What it implements](#what-it-implements)
* [What the providers were checked against](#what-the-providers-were-checked-against)

## What the artifacts promise

* Binary compatibility within a major version is checked by [MiMa](https://github.com/lightbend/mima) on every
  build; `versionScheme := "semver-spec"` describes what the artifacts promise.
* Every deliberate break inside a major version is listed here and carries a matching MiMa exclusion in `build.sbt`,
  so nothing is waived silently. A major release has no such exceptions: its migration guide below is what the major
  version covers.
* Deprecations get at least one minor release before removal.
* `Effect` is `bridge4s.AsyncEffect` and follows the promises of bridge4s. `HttpClient` and `JsonCodec` are one and two methods and
  are not expected to grow.
* Configuration types (`OAuthClientConfig`, `Endpoints`, `AuthorizationOptions`, `OidcConfig`, `JwtValidation`) are
  builders with a private constructor, not case classes, so adding an option is not a binary break.
* So are the types read from a server or carried between requests: `TokenResponse`, `ServerMetadata`,
  `Introspection`, `DeviceAuthorization`, `AuthorizationFlow`, `HttpRequest`, `Jwk` and `UserProfile`. Each is built
  from its required fields, `TokenResponse(accessToken, issuedAt)` for instance, and a `with…` method per field takes
  that field's own type, so `withRefreshToken(None)` clears what `copy` used to. A field a later release adds is one
  more `with…` method. They compare by value, as the case classes did, and no longer destructure in a pattern.
* `oauth4s-kyo` depends on a Kyo release candidate. Until Kyo reaches 1.0.0 final, that module sits outside the binary
  compatibility promise the other artifacts make.
* `OAuthClient`, `OidcClient`, `Provider`, `TokenSource` and `JwksSource` are traits the library implements. A method
  added to one of them is a source break for an implementation of your own — a decorator, a test double — and is listed
  in the changelog as one.
* `ErrorCode`, `OAuthError` and `JwtError` are enums that grow. Match with a default case.
* **A provider's constants follow the provider.** When Meta retires a Graph API version or a provider moves a host, the
  constant changes in a patch release. `config(…)` and `from(config)` are how to pin what a release would otherwise
  move.
* Everything under an `internal` package is not API, whatever its visibility in the bytecode.

## Upgrading from 2.x to 3.0.0

Recompile. Calls, configuration and the imports of the instances are the same.

* `oauth4s.Effect` is now `bridge4s.AsyncEffect`, from the new dependency [bridge4s](https://github.com/Sendline-now/bridge4s). An `Effect` of
  your own has more members to implement and no `background`: it needs `start` instead.
* The instance for `scala.util.Try` still comes with `import oauth4s.Effect.given`.

## Upgrading from 1.0.1 to 2.0.0

A major release: MiMa is not asked about `1.x`. A service that signs users in with a provider and catches
`OAuth4sException` compiles as it is. What can need a change:

| `1.0.1` | `2.0.0` |
| --- | --- |
| `provider.profile(tokens)` | `provider.profile(tokens, identity)`, with the `login.identity` you stored |
| `oidc.userInfo(accessToken)` | `oidc.userInfo(tokens)`, or `oidc.userInfo(tokens.response, subject)` |
| `oidc.verify(idToken, flow.nonce)`, `oidc.verify(idToken)` | `oidc.verify(idToken, nonce)`, `oidc.verifyWithoutNonce(idToken)` |
| `tokens.user.subject: Option[String]` | `tokens.user.subject: String`, also `tokens.subject` and `tokens.identity` |
| `source.invalidate` | `source.invalidate(token)`, with the token that was refused |
| `Microsoft.Common`, `Microsoft.Organizations`, `Microsoft.Consumers` | `Microsoft.Tenant.Common`, … |
| `Microsoft(id, secret, "a tenant id")` | `Microsoft.Tenant.parse(id)`, or `Microsoft.Tenant.named(domain)` for a domain |
| `Jwt.parse(text)` | `UnverifiedJwt.parse(text)`; a `Jwt` comes from `JwtVerifier` only |
| `DeviceAuthorization(deviceCode, userCode, uri, issuedAt)` | `DeviceAuthorization(deviceCode, userCode, uri, expiresIn, issuedAt)` |
| `OAuthError.StateMismatch(_, _)` in a pattern | `OAuthError.StateMismatch` |
| `OAuthError.IssuerMismatch(expected, received)` | `received` is an `Option[String]` |
| `error.message` with the server's description in it | `error.details`; `message` is safe to log and no longer has it |
| `s"$token"`, `s"$state"`, `s"$secret"` | `token.value`, …: interpolation prints a mask now |
| `Scope.parse("a,b")` | `Scope.parse("a,b", ",")`; without a separator only whitespace divides |
| an `Effect` of your own | needs `background`: start the effect, return at once, call `done` exactly once however it ends |
| a `JwksSource`, `TokenSource` or `Provider` of your own | the changed signatures above |

What behaves differently without a change in the code:

- **A flow is checked more strictly.** `complete` refuses a callback with a doubled parameter, checks `state` before it
  believes an `error`, and requires `iss` from a server whose metadata announces it. An OpenID Connect flow without a
  nonce, and a flow that another provider started, are refused. A flow stored by 1.0.1 does not say which provider
  started it and is finished as before, so a sign-in under way during the deployment goes through.
- **An ID token needs `sub` and `iat`**, and may not name an audience other than this client unless
  `OidcConfig.trustingAudiences` has it. RSA keys under 2048 bits are refused.
- **Extra parameters replace, they do not add.** `withParameter(name, value)` twice keeps the second value; a parameter the
  client sets itself is refused.
- **`RedirectUri` and `Issuer` are checked when they are made**, like `Endpoint`: an address without a scheme or with a
  fragment throws.
- **HTTP is bounded.** No redirects, thirty seconds, one mebibyte. `JdkHttpClient.from` refuses a client that follows
  redirects.
- **Store tokens as before.** Documents written by 1.0.1 are read by 2.0.0. New ones keep fractions of a second.
- **Accounts stored under `profile.id` stay valid.** It is the subject of `login.identity`.

## Upgrading from 1.0.0 to 1.0.1

Binary compatible: MiMa checks `1.0.1` against `1.0.0` and finds nothing. Nothing to change in calling code. The
release moves `oauth4s-rapid` to rapid `2.10.0` and `oauth4s-jsoniter` to jsoniter-scala `2.45.0`.

## Upgrading from 0.1.1 to 1.0.0

A major release: MiMa is not asked about `0.1.x`. The source changes are mechanical.

| `0.1.1` | `1.0.0` |
| --- | --- |
| `TokenResponse(accessToken, tokenType, expiresIn, …)` | `TokenResponse(accessToken, issuedAt).withExpiresIn(…)…` |
| `UserProfile("github", id, name, login, email, None, picture, json)` | `UserProfile("github", id, json).withName(name).withUsername(login)…` |
| `AuthorizationFlow(url, state, redirectUri, verifier, nonce)` | `AuthorizationFlow(url, state, redirectUri).withVerifier(verifier).withNonce(nonce)` |
| `Jwk(key, keyId, algorithm, use)` | `Jwk(key).withKeyId(keyId).withAlgorithm(algorithm).withUse(use)` |
| `HttpRequest(method, url, headers, body)` | `HttpRequest(method, url).withHeaders(headers).withBody(body)`, or `HttpRequest.get` and `HttpRequest.post` as before |
| `ServerMetadata(…)`, `Introspection(…)`, `DeviceAuthorization(…)` | `ServerMetadata(issuer)`, `Introspection(active)`, `DeviceAuthorization(deviceCode, userCode, verificationUri, issuedAt)`, then `with…` |
| `value.copy(field = x)` | `value.withField(x)` |
| `case TokenResponse(token, _, _, …) =>` | `case response: TokenResponse =>` and read the fields |

Nothing else changes for calling code: every field is still a `val` of the same name and type, and `fromJson` reads
what it read. `JdkHttpClient` now sends with `sendAsync`, so on cats-effect, ZIO and Kyo a request in flight holds no
thread; an `Effect` of your own keeps working through the default `fromCompletableFuture`, which waits in `blocking`.
`toString` of `AuthorizationFlow` no longer prints the PKCE verifier. It still prints the `url`, and the state is in it;
2.0.0 leaves both out.

## What it is built and tested against

| | Version |
| --- | --- |
| Scala | `3.9.0` (built on the LTS); the `it` module compiles on `3.10.1` against it |
| JDK, to run | 17 or newer: every module is compiled to Java 17 class files. `oauth4s-rapid` and `oauth4s-ox` need 21, because both run on virtual threads, and `oauth4s-kyo` needs 25, because Kyo ships Java 25 class files |
| JDK, to build | 25 or newer, checked when the build loads |
| cats-effect | `3.7.2` |
| ZIO | `2.1.27` |
| Kyo | `1.0.0-RC7` |
| rapid | `2.10.0` |
| ox | `1.1.3` |
| http4s | `0.23.39` (`http4s-client` only) |
| sttp client | `4.1.4` |
| circe | `0.14.17` |
| zio-json | `1.1.3` |
| jsoniter-scala | `2.45.0` (`jsoniter-scala-core` only; the macros are yours to add) |

`oauth4s-core`, `oauth4s-jwt`, `oauth4s-oidc`, `oauth4s-providers`, `oauth4s-http-jdk` and `oauth4s-testkit` have no
dependency outside the JDK and the Scala library. Cryptography is `java.security` and `javax.crypto`; no provider is
registered and none is required beyond the JDK's own.

## What it implements

| Specification | What is implemented | What is not |
| --- | --- | --- |
| [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749), OAuth 2.0 | the authorization code, client credentials and refresh grants; `client_secret_basic`, `client_secret_post` and public clients; error responses | the implicit and password grants, on purpose |
| [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) (draft) | the parts that concern a client: PKCE by default, exact redirect URI, no implicit, no password. `redirect_uri` is still sent with the code, as OAuth 2.0 requires. Providers that cannot do PKCE run without it | sender-constrained refresh tokens are the server's business |
| [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), PKCE | `S256` and `plain`, verifier generation and validation | |
| [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750), bearer tokens | the `Authorization: Bearer` header on `resource` and UserInfo | the form and query parameter forms |
| [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009), revocation | both token types, with the hint | |
| [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662), introspection | the JSON response | the signed JWT response of RFC 9701 |
| [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), server metadata | discovery with the issuer check; the endpoints and the capability lists | signed metadata |
| [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628), device grant | the request, polling, `slow_down`, expiry | |
| [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068), JWT access tokens | `JwtValidation.accessToken`: the type, the issuer, the audience and the required claims | the `acr` and `amr` claims are yours to read |
| [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207), issuer identification | `iss` on the callback compared with the configured issuer, and required when the metadata announces it | |
| [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693), token exchange | through `requestToken`; the grant type is named | a typed request |
| [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | the code flow, ID token validation (§3.1.3.7) including `azp`, `nonce` and `at_hash`, UserInfo | the implicit and hybrid flows, `claims` and `request` parameters, encrypted or signed UserInfo, `max_age` and `acr` checks |
| [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) | the provider configuration document | WebFinger |
| [RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) | the logout URL | front- and back-channel logout |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515), JWS | compact serialization, verification and signing | JSON serialization, unencoded payloads (`b64`), `crit` extensions |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517), JWK | `RSA`, `EC` and `oct` public keys, key sets, `kid`, `use`, `alg` | private keys in JWK form, `x5c` chains, `OKP` |
| [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518), JWA | `RS256`–`512`, `PS256`–`512`, `ES256`–`512`, `HS256`–`512` | `none`, on purpose; `EdDSA` |
| [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), JWT | `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti` and custom checks | encrypted tokens (JWE) |
| OAuth 1.0a, OpenID 2.0 | nothing | everything: both are obsolete |

## What the providers were checked against

The endpoints, the scopes and the response shapes of the eight providers were read from each provider's documentation
and, where one exists, from its live discovery document on 2026-11-12:

| Provider | Hosts | Checked against |
| --- | --- | --- |
| Google | `accounts.google.com`, `oauth2.googleapis.com`, `openidconnect.googleapis.com` | the discovery document and the OpenID Connect guide |
| Microsoft | `login.microsoftonline.com`, `graph.microsoft.com` | the discovery documents of `common`, `organizations` and `consumers`, and the identity platform reference |
| Apple | `appleid.apple.com` | the discovery document and the Sign in with Apple REST API reference |
| Facebook | `www.facebook.com`, `graph.facebook.com`, Graph API `v27.0` | the manual login flow guide and the Graph API changelog |
| Instagram | `www.instagram.com`, `api.instagram.com`, `graph.instagram.com` | the Instagram API with Instagram Login guide |
| Strava | `www.strava.com` | the authentication guide and the API reference |
| VK ID | `id.vk.ru` | the VK ID API description |
| X | `x.com`, `api.x.com` | the RFC 8414 metadata and the OAuth 2.0 guide |

The tests run each provider against responses in the documented shape, not against the provider: none of them offers
a sandbox a build can sign in to. Three things could not be confirmed from documentation and are worth knowing:

- **X does not document the JSON of its token response.** It is read as an RFC 6749 response, which is what the
  metadata implies.
- **Apple does not document PKCE.** It is off for Apple; the client secret and the nonce are what protect that flow.
- **Facebook documents its token request as a `GET`.** See [known gaps](ROADMAP.md#known-gaps).

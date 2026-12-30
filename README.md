<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logos/oauth4s-dark.svg">
    <img src="logos/oauth4s-light.svg" alt="oauth4s" height="96">
  </picture>
</p>

# oauth4s

An OAuth 2.0 and OpenID Connect client for `Scala 3`. It signs users in with Google, Apple, Microsoft and five more
providers, or with any server that speaks the protocol, and keeps the tokens of your services fresh.

[![CI](https://github.com/sendline-now/oauth4s/actions/workflows/ci.yml/badge.svg)](https://github.com/sendline-now/oauth4s/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/now.sendline/oauth4s-core_3?color=blue)](https://central.sonatype.com/search?q=g:now.sendline%20oauth4s)
[![Docs](https://img.shields.io/badge/docs-oss.sendline.now-blue)](https://oss.sendline.now/oauth4s/)
[![Scala 3](https://img.shields.io/badge/Scala-3-blue)](https://www.scala-lang.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

If oauth4s saves you time, a ⭐ on GitHub helps other Scala developers find it.

`oauth4s` works with `cats-effect`, `ZIO`, `Kyo`, `rapid`, `ox` or no effect system at all. The runtime, the HTTP client and
the JSON library are separate modules, each brought in with one `given`, and `oauth4s-core` depends on none of them.

## What you get

* **Sign-in in two calls.** `authorize` gives the address for the browser, `login` takes the callback and returns the
  user and the tokens. Eight providers are ready to use: Google, Microsoft, Apple, Facebook, Instagram, Strava, VK ID
  and X.
* **The checks are on by default.** The `state`, the nonce and the signature of the ID token are checked for you, the
  profile is compared with the user who signed in, and PKCE is used wherever the provider supports it.
* **Tokens that stay fresh.** A `TokenSource` renews a token before it expires, with one request for everyone who waits,
  and can save the new one to your database before anyone uses it.
* **Errors you can match on.** `OAuthError.Rejected(ErrorCode.InvalidGrant, …)` is a pattern. Providers that answer in
  their own dialect end up in the same value.
* **Secrets stay out of logs.** Tokens, codes and secrets are masked in `toString`, and an error message never repeats
  what a server wrote.
* **Mistakes do not compile, or fail at once.** A client that needs a secret cannot be built without one, and an
  endpoint that is not `https` is refused where it is written.
* **Tests without an account.** `oauth4s-testkit` has an authorization server on a loopback port, an issuer that signs
  tokens and an HTTP client with a script.

## Quick start

This example uses `cats-effect` and the HTTP client of the JDK:

```scala
libraryDependencies ++= Seq(
  "now.sendline" %% "oauth4s-cats"      % "3.1.0", // core + cats-effect
  "now.sendline" %% "oauth4s-http-jdk"  % "3.1.0", // java.net.http: no HTTP library to add
  "now.sendline" %% "oauth4s-providers" % "3.1.0", // Google, Microsoft, Apple, …; brings oidc and jwt
  "now.sendline" %% "oauth4s-testkit"   % "3.1.0" % Test,
)
```

Sign-in with Google:

```scala
import cats.effect.IO

import oauth4s.*
import oauth4s.http.HttpClient
import oauth4s.http.jdk.JdkHttpClient
import oauth4s.providers.{Google, Login}

import oauth4s.runtime.cats.CatsInstances.given

given HttpClient[IO] = JdkHttpClient[IO]()

val google   = Google[IO](ClientId("…apps.googleusercontent.com"), ClientSecret("…"))
val redirect = RedirectUri("https://app.example.com/callback")

// 1. send the browser to flow.url and keep the flow next to the user's session
val start: IO[AuthorizationFlow] = google.authorize(redirect)

// 2. the provider sends the browser back
def signedIn(flow: AuthorizationFlow, requestUrl: String): IO[Login] =
  google.login(flow, AuthorizationCallback.fromUrl(requestUrl))
```

`Login` has the `identity` to store an account under, the `tokens`, and a `profile` with the name, the email and the
picture. Keep the flow in a cookie or a session between the two requests;
[FlowSeal](docs/authorization-code.md#what-a-flow-carries) makes it fit for a cookie.

`oauth4s` needs Scala 3.9 or newer and JDK 17 or newer (21 for `oauth4s-rapid` and `oauth4s-ox`, 25 for `oauth4s-kyo`).
[Getting started](docs/getting-started.md) explains each line, and has a complete program you can run without an account
at a provider.

## A short tour

Imports are left out; [Getting started](docs/getting-started.md#where-things-live) lists the packages.

### Any OpenID Connect server

Keycloak, Auth0, Okta or your own: the endpoints and the keys come from the server's own description.

```scala
val sso: IO[OidcClient[IO]] =
  OidcClient.discover[IO](Issuer("https://sso.example.com"), ClientId("client-1"), ClientAuthentication.SecretBasic(ClientSecret("…")))
```

More in [OpenID Connect](docs/openid-connect.md).

### A token for a service

```scala
final class Invoices(client: OAuthClient[IO]):
  private val tokens = TokenSource.clientCredentials(client, Scope.of("invoices:read"))

  def all(fetch: AccessToken => IO[List[String]]): IO[List[String]] = tokens.accessToken.flatMap(fetch)
```

The token is asked for once and renewed before it expires. More in
[Other grants and fresh tokens](docs/other-grants.md#a-token-that-stays-fresh).

### Protecting your own API

```scala
val keys  = JwksSource.remote[IO](Endpoint("https://auth.example.com/jwks"))
val rules = JwtValidation.accessToken(issuer = "https://auth.example.com", audience = "https://api.example.com")

def caller(bearer: String): IO[Option[String]] = JwtVerifier.verify[IO](bearer, keys, rules).map(_.claims.subject)
```

An expired token, a token for another API, or an ID token is refused. More in [JWT, JWK and JWKS](docs/jwt.md) and in
[the recipe](RECIPES.md#protecting-your-own-api).

### Errors

```scala
def answer(signIn: IO[Login]): IO[String] =
  signIn.attempt.map {
    case Right(login)                    => s"signed in as ${login.profile.id}"
    case Left(refusal: OAuth4sException) => refusal.error.message // safe to log and to show
    case Left(_)                         => "something else went wrong"
  }
```

More in [Errors](docs/errors.md).

### Tests without a provider

```scala
def signedIn(server: FakeAuthorizationServer, client: OidcClient[IO], redirect: RedirectUri): IO[String] =
  for
    flow   <- client.authorize(redirect)
    tokens <- client.complete(flow, AuthorizationCallback.fromUrl(server.approve(flow.url)))
  yield tokens.subject
```

`server.approve` plays the browser and the user who says yes. More in [Testing](docs/testing.md).

## Choose a runtime

| Module | Effect | Import |
| --- | --- | --- |
| `oauth4s-cats` | any `F` with `cats.effect.Async` | `oauth4s.runtime.cats.CatsInstances.given` |
| `oauth4s-zio` | `zio.Task` | `oauth4s.runtime.zio.ZioInstances.given` |
| `oauth4s-kyo` | `A < (Async & Abort[Throwable])` | `oauth4s.runtime.kyo.KyoInstances.given` |
| `oauth4s-rapid` | `rapid.Task` | `oauth4s.runtime.rapid.RapidInstances.given` |
| `oauth4s-ox` | `Direct[A]`, which is `Ox ?=> A` | `oauth4s.runtime.ox.OxInstances.given` |
| `oauth4s-core` | `scala.util.Try`, on the calling thread | nothing |

To change runtime, swap the module and the import. The calls stay the same. See [Runtimes](docs/runtimes.md).

## Choose an HTTP client

| Module | Client | You write |
| --- | --- | --- |
| `oauth4s-http-jdk` | `java.net.http`, nothing to add | `JdkHttpClient[IO]()` |
| `oauth4s-http4s` | any http4s `Client` | `Http4sHttpClient(client)` |
| `oauth4s-sttp` | any sttp client 4 `Backend` | `SttpHttpClient(backend)` |

A client of your own is one method. See [HTTP clients](docs/http-clients.md).

## Choose a JSON codec

You do not have to: `oauth4s-core` has one built in. Add `oauth4s-circe`, `oauth4s-zio-json` or `oauth4s-jsoniter` to
decode profiles and claims with your own decoders, and to store tokens the way the rest of your data is stored. See
[JSON codecs](docs/json-codecs.md).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Getting started](docs/getting-started.md) | installing, the quick start line by line, a program to run, the packages |
| [The authorization code flow](docs/authorization-code.md) | configuration, the flow and its cookie, what `complete` checks, client authentication |
| [OpenID Connect](docs/openid-connect.md) | discovery, the ID token, UserInfo, keys, logout |
| [Providers](docs/providers.md) | the eight providers, what differs, which `id` to store, linking accounts |
| [Other grants and fresh tokens](docs/other-grants.md) | client credentials, refresh, devices, revocation, introspection, `TokenSource` |
| [JWT, JWK and JWKS](docs/jwt.md) | checking bearer tokens, rules, algorithms, signing |
| [Errors](docs/errors.md) | `OAuthError`, `JwtError`, what is safe to log |
| [Runtimes](docs/runtimes.md) | the five runtimes, `Try`, a runtime of your own |
| [HTTP clients](docs/http-clients.md) | the three adapters, redirects, limits, timeouts |
| [JSON codecs](docs/json-codecs.md) | the built-in codec, the three libraries, storing a token |
| [Testing](docs/testing.md) | the fake server, the scripted client, the test issuer |
| [Coming from sttp-oauth2](docs/coming-from-sttp-oauth2.md) | both on one backend, stored tokens and sign-ins in progress, the calls, what may be refused |

[RECIPES.md](RECIPES.md) has longer answers: a sign-in with a cookie, a user's tokens, guarding an API, a provider of
your own, Sign in with Apple from the key file. Runnable applications for cats-effect, ZIO, `Try` and the providers are
in [examples/](examples/src/main/scala/oauth4s/examples).

## Modules

Published for `Scala 3.9 LTS` under `now.sendline`:

| Module | Depends on | What |
| --- | --- | --- |
| `oauth4s-core` | nothing | The client, the protocol model, discovery, `TokenSource`, the three SPIs, the built-in JSON codec |
| `oauth4s-jwt` | core | JWT parsing, verification and signing, JWK, JWKS with a cached remote source |
| `oauth4s-oidc` | core, jwt | `OidcClient`: ID token validation, UserInfo, logout |
| `oauth4s-providers` | oidc | Google, Microsoft, Apple, Facebook, Instagram, Strava, VK ID, X, and `Provider.oauth` / `Provider.oidc` for your own |
| `oauth4s-cats`, `-zio`, `-kyo`, `-rapid`, `-ox` | core, the runtime | `Effect[F]` |
| `oauth4s-http-jdk` | core | `HttpClient[F]` on `java.net.http` |
| `oauth4s-http4s` | core, http4s-client 0.23 | `HttpClient[F]` on an http4s `Client` |
| `oauth4s-sttp` | core, sttp client 4 | `HttpClient[F]` on an sttp `Backend` |
| `oauth4s-circe`, `-zio-json`, `-jsoniter` | core, the library | `JsonCodec`, the decoder bridge, codecs for `TokenResponse` |
| `oauth4s-testkit` | core, jwt | `StubHttpClient`, `TestIssuer`, `FakeAuthorizationServer` |

```mermaid
flowchart LR
    app["your service"] --> providers
    app --> oidc
    app --> core

    subgraph core["oauth4s-core · no dependencies"]
        C["OAuthClient · code + PKCE, client credentials, refresh, device, revoke, introspect"]
        M["ClientId · Scope · Endpoint · TokenResponse · OAuthError"]
        S["Effect · HttpClient · JsonCodec"]
    end

    providers["oauth4s-providers<br/>Google · Microsoft · Apple · Facebook<br/>Instagram · Strava · VK ID · X"] --> oidc
    oidc["oauth4s-oidc<br/>discovery · ID token · UserInfo · logout"] --> jwt
    jwt["oauth4s-jwt<br/>JWT · JWK · JWKS"] --> core

    RT["runtime<br/>cats-effect · ZIO · Kyo · rapid · ox"] -->|given Effect| core
    HT["http<br/>java.net.http · http4s · sttp"] -->|HttpClient| core
    JS["json<br/>circe · zio-json · jsoniter"] -->|given JsonCodec| core
```

## Compatibility

Binary compatibility within a major version is checked by [MiMa](https://github.com/lightbend/mima) on every build.
`oauth4s-kyo` sits outside the promise while Kyo is on a release candidate.

What each release promises, the migration guides, the versions it is built against and the specifications it implements
are in **[COMPATIBILITY.md](COMPATIBILITY.md)**. What changed in each release is in **[CHANGELOG.md](CHANGELOG.md)**. What
is not covered yet, and the gaps to know about, are in **[ROADMAP.md](ROADMAP.md)**.

## Benchmarks

An API verifies a bearer token on every request, so that is where the library's own cost adds up. `oauth4s` is measured
against Nimbus JOSE+JWT, jose4j, auth0 java-jwt and jwt-scala on the same tokens and keys, and against the Nimbus OAuth
2.0 SDK and sttp-oauth2 on a live authorization server. One call, lower is better:

<!-- report:headline -->

| Time and memory of one call | **oauth4s** | Nimbus |
| --- | ---: | ---: |
| Verify an RS256 token | 22.3 µs, 22.9 KB | 31.1 µs, 36.6 KB |
| Verify an ES256 token | 337 µs, 43.0 KB | 344 µs, 56.9 KB |
| Get a token with client credentials | 799 µs, 34.3 KB | 666 µs, 61.4 KB |

<!-- /report -->

`oauth4s` verifies an RS256 token a quarter faster than Nimbus with a third less memory, and ES256 costs both the same,
because the JDK's ECDSA takes nearly all of it. Nimbus gets a token about 0.13 ms faster here on cats-effect; `oauth4s`
allocates half as much.
The other libraries, the JSON codecs, the HTTP clients, the runtimes and how it was measured are in
**[BENCHMARKS.md](BENCHMARKS.md)**.

## Design notes

Four decisions shape the library.

* **`core` depends on nothing.** The effect, the HTTP client and the JSON codec are three small interfaces.
* **The flow is a value, not a session.** `authorize` returns it and `complete` takes it back, so you decide where it
  lives.
* **What was verified stays in the type.** A `Jwt` has been verified, an `UnverifiedJwt` has not.
* **A provider is a configuration and its exceptions**, so every provider goes through the same checks.

The reasons, and what was rejected: **[DESIGN.md](DESIGN.md)**.

## How it compares

- **[sttp-oauth2](https://github.com/polyvariant/sttp-oauth2)** is an OAuth 2.0 client on sttp, with the
  authorization code, password and client credentials grants, and introspection. `oauth4s` adds OpenID Connect
  (discovery and ID token verification), PKCE by default, the device flow, revocation, eight providers, and a choice of
  `java.net.http`, `http4s` or `sttp` underneath. The guide [Coming from sttp-oauth2](docs/coming-from-sttp-oauth2.md)
  shows how to move.
- **[pac4j](https://github.com/pac4j/pac4j)** is a Java security engine for many protocols (SAML, CAS, LDAP and more),
  with framework bindings such as [play-pac4j](https://github.com/pac4j/play-pac4j). `oauth4s` does OAuth and OpenID
  Connect only, as a plain Scala 3 library.
- **[jwt-scala](https://github.com/jwt-scala/jwt-scala)** encodes and decodes JWTs; it does not run OAuth flows.
  `oauth4s-jwt` covers what OpenID Connect needs.
- **[Silhouette](https://github.com/playframework/play-silhouette)** is an authentication layer for Play: signed-in
  users, passwords, one-time codes and social providers. The original repository is archived, and the Play organization
  maintains this fork. `oauth4s` does the OAuth and OpenID Connect part only, in any application.
- **[tsec](https://github.com/jmcardon/tsec)** is archived.

## Adopters

- [Sendline](https://sendline.now)

Using oauth4s in production? Open a pull request adding your company to this list.

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and test the project
and where a change goes. The [code of conduct](CODE_OF_CONDUCT.md) applies everywhere; please report security issues per
[SECURITY.md](SECURITY.md) and not in a public issue.

## License

Apache 2.0, see [LICENSE](LICENSE).

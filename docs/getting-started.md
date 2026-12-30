# Getting started

[← back to the README](../README.md) · [all guides](README.md)

This guide installs `oauth4s`, runs a sign-in on your machine, and walks through the quick start.

* [Install](#install)
* [A first run, without an account](#a-first-run-without-an-account)
* [The quick start, line by line](#the-quick-start-line-by-line)
* [Where things live](#where-things-live)
* [Changing a piece](#changing-a-piece)
* [Next](#next)

## Install

A runtime, an HTTP client, and what you want to do with them:

```scala
libraryDependencies ++= Seq(
  "now.sendline" %% "oauth4s-cats"      % "3.1.0", // core + cats-effect
  "now.sendline" %% "oauth4s-http-jdk"  % "3.1.0", // java.net.http: no HTTP library to add
  "now.sendline" %% "oauth4s-providers" % "3.1.0", // Google, Microsoft, Apple, …; brings oidc and jwt
  "now.sendline" %% "oauth4s-testkit"   % "3.1.0" % Test,
)
```

A service that only asks for tokens of its own does not need `oauth4s-providers`. The
[module table](../README.md#modules) lists every artifact.

Requirements: Scala 3.9 or newer, and JDK 17 or newer. `oauth4s-rapid` and `oauth4s-ox` need 21, `oauth4s-kyo` needs 25, like the
libraries they wrap.

## A first run, without an account

A real provider wants an application registered with it first. `oauth4s-testkit` has an authorization server that runs
inside your program, so you can see a whole sign-in before that. Add the testkit without `% Test` to run this:

```scala
import cats.effect.{IO, IOApp, Resource}

import oauth4s.*
import oauth4s.http.HttpClient
import oauth4s.oidc.OidcClient
import oauth4s.http.jdk.JdkHttpClient
import oauth4s.testkit.FakeAuthorizationServer

import oauth4s.runtime.cats.CatsInstances.given

object Main extends IOApp.Simple:
  private given HttpClient[IO] = JdkHttpClient[IO]()

  private val server   = Resource.make(IO(FakeAuthorizationServer.start()))(server => IO(server.close()))
  private val redirect = RedirectUri("http://127.0.0.1/callback")

  def run: IO[Unit] =
    server.use { server =>
      for
        client <- OidcClient.discover[IO](server.issuer, server.clientId, ClientAuthentication.SecretBasic(server.clientSecret))
        flow   <- client.authorize(redirect, AuthorizationOptions.scoped("email"))
        landed  = server.approve(flow.url) // stands for the browser and the user who says yes
        tokens <- client.complete(flow, AuthorizationCallback.fromUrl(landed))
        user   <- client.userInfo(tokens)
        _      <- IO.println(s"${user.subject} signed in as ${user.email.getOrElse("nobody")}")
      yield ()
    }
```

It prints `user-1 signed in as user@example.com`. Discovery, the code exchange with PKCE, the keys that verify the ID
token, and the profile went over real HTTP to `127.0.0.1`.

## The quick start, line by line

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

What each part does:

* `import oauth4s.runtime.cats.CatsInstances.given` selects the runtime. It supplies the `Effect[IO]` every call needs.
* `given HttpClient[IO]` is the client that sends the requests. This one is the client of the JDK.
* `Google[IO](…)` is a `Provider`: Google's endpoints, its default scope and what it does differently. Building it sends
  nothing.
* `RedirectUri` is the address of your route that receives the callback. Register the same one with the provider.
* `authorize` makes the `state`, the nonce and the PKCE verifier, and returns them in an `AuthorizationFlow` with the
  `url` to send the browser to.
* `login` takes that flow and the callback. It compares the `state`, exchanges the code with the verifier, verifies the
  ID token against Google's keys and the nonce, and reads the profile. Any of these can fail, with an
  [`OAuth4sException`](errors.md).

`Login` is the `identity` to store an account under, the `tokens`, and a `UserProfile`: `provider`, `id`, `name`,
`username`, `email`, `emailVerified`, `picture` and `raw`.

Two things are yours:

* **Keep the flow between the two requests, in the same browser.** `FlowSeal` turns it into the value of a cookie. See
  [What a flow carries](authorization-code.md#what-a-flow-carries) and
  [the recipe](../RECIPES.md#keeping-the-flow-between-two-requests).
* **Store accounts under `login.identity`**, not under the email. See
  [Profiles and accounts](providers.md#profiles-and-accounts).

## Where things live

| Package | What is in it |
| --- | --- |
| `oauth4s` | `OAuthClient`, `OAuthClientConfig`, `Endpoints`, `ClientAuthentication`, `AuthorizationFlow`, `AuthorizationCallback`, `FlowSeal`, `TokenResponse`, `TokenSource`, `Scope`, `OAuthError`, `Effect`, and the types of ids, secrets and tokens |
| `oauth4s.oidc` | `OidcClient`, `OidcConfig`, `OidcTokens`, `Identity`, `UserInfo` |
| `oauth4s.providers` | `Google`, `Microsoft`, `Apple`, `Facebook`, `Instagram`, `Strava`, `VkId`, `X`, `Provider`, `Login`, `UserProfile` |
| `oauth4s.jwt` | `JwtVerifier`, `JwtValidation`, `Jwt`, `UnverifiedJwt`, `JwtSigner`, `Jwks`, `JwksSource`, `JwtError` |
| `oauth4s.http` | `HttpClient`, `HttpRequest`, `HttpResponse` |
| `oauth4s.json` | `Json`, `JsonCodec`, `JsonDecoder`, `JsonError` |
| `oauth4s.testkit` | `FakeAuthorizationServer`, `StubHttpClient`, `TestIssuer` |
| `oauth4s.runtime.cats`, `.zio`, `.kyo`, `.rapid`, `.ox` | the `given` instances of a runtime |
| `oauth4s.http.jdk`, `.http4s`, `.sttp` | `JdkHttpClient`, `Http4sHttpClient`, `SttpHttpClient` |
| `oauth4s.json.circe`, `.zio`, `.jsoniter` | the `given` instances of a JSON library |

## Changing a piece

Every piece is replaceable without touching the code between the imports:

| To change | Swap | For |
| --- | --- | --- |
| the runtime | `oauth4s-cats` and its import | `oauth4s-zio`, `oauth4s-kyo`, `oauth4s-rapid`, `oauth4s-ox`, or nothing at all for `scala.util.Try` |
| the HTTP client | `oauth4s-http-jdk` and `JdkHttpClient` | `oauth4s-http4s`, `oauth4s-sttp`, or [one of your own](http-clients.md#a-client-of-your-own) |
| the JSON library | nothing: a codec is built in | `oauth4s-circe`, `oauth4s-zio-json`, `oauth4s-jsoniter` |
| the provider | `Google` | another of the [eight](providers.md), any OpenID Connect issuer, or a plain OAuth 2.0 server |

[Runtimes](runtimes.md), [HTTP clients](http-clients.md) and [JSON codecs](json-codecs.md) have the imports, and
[examples/](../examples/src/main/scala/oauth4s/examples) has applications for cats-effect, ZIO, `Try` and the providers.

## Next

* [Providers](providers.md): what each provider does differently, and how to store and link accounts.
* [The authorization code flow](authorization-code.md): the cookie, the checks and the configuration.
* [Errors](errors.md): what can fail, and what to tell the user.
* [Testing](testing.md): the sign-in above as a test.

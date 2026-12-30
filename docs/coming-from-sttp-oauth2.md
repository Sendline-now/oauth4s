# Coming from sttp-oauth2

[← back to the README](../README.md) · [all guides](README.md)

Both libraries can send their requests through the same sttp client 4 backend, with the same client id and secret, so
they work side by side in one application and you can move one client at a time:

```scala
def both(tokenUrl: String, id: String, secret: String, backend: Backend[IO]): (AccessTokenProvider[IO], TokenSource[IO]) =
  given HttpClient[IO] = SttpHttpClient(backend) // the same backend for both

  val before = AccessTokenProvider[IO](Uri.unsafeParse(tokenUrl), NonEmptyString.unsafeFrom(id), Secret(secret))(backend)
  val config = OAuthClientConfig(ClientId(id), ClientAuthentication.SecretPost(ClientSecret(secret)), Endpoints.of(Endpoint(tokenUrl)))

  (before, TokenSource.clientCredentials(OAuthClient[IO](config)))
```

The grants stay the same, and a refresh token that one library obtained works in the other. What changes is who looks
after a sign-in: `oauth4s` makes the `state` and the PKCE verifier and checks them, where with `sttp-oauth2` that is
your code.

The part that needs care is what exists at the moment of the deploy: users who are on the provider's page, and tokens in
your database. Read [What is already stored](#what-is-already-stored) before you move a sign-in.

This page was checked against `sttp-oauth2` 0.21.0 with its circe and cats-effect cache modules.

* [Side by side](#side-by-side)
* [Before you start](#before-you-start)
* [One client at a time](#one-client-at-a-time)
* [What is already stored](#what-is-already-stored)
* [What may be refused](#what-may-be-refused)
* [The calls](#the-calls)
* [What behaves differently](#what-behaves-differently)
* [Tests](#tests)

## Side by side

The examples use cats-effect, and `Session` stands for the server-side session of one browser.

### A token for a service

`oauth4s` has one client for all grants. `TokenSource` is the cache, with one scope per source:

<table>
<tr><th width="50%">sttp-oauth2</th><th width="50%">oauth4s</th></tr>
<tr><td valign="top">

```scala sttp-oauth2
val provider = AccessTokenProvider[IO](
  server.addPath("token"),
  NonEmptyString.unsafeFrom(id),
  Secret(secret),
)(backend)

val cached: IO[AccessTokenProvider[IO]] =
  CachingAccessTokenProvider.refCacheInstance(provider)

def bearer(
    tokens: AccessTokenProvider[IO]
): IO[String] =
  tokens
    .requestToken(Scope.of("read"))
    .map(_.accessToken.value)
```

</td><td valign="top">

```scala oauth4s
given HttpClient[IO] = SttpHttpClient(backend)

val endpoints = Endpoints
  .of(
    Endpoint(s"$server/authorize"),
    Endpoint(s"$server/token"),
  )
  .withIntrospection(Endpoint(s"$server/introspect"))

val client = OAuthClient[IO](
  OAuthClientConfig(
    ClientId(id),
    ClientAuthentication.SecretPost(
      ClientSecret(secret)
    ),
    endpoints,
  )
)

val tokens: TokenSource[IO] =
  TokenSource.clientCredentials(
    client, Scope.of("read")
  )

def bearer: IO[String] =
  tokens.accessToken.map(_.value)
```

</td></tr>
</table>

### Signing a user in

<table>
<tr><th width="50%">sttp-oauth2</th><th width="50%">oauth4s</th></tr>
<tr><td valign="top">

```scala sttp-oauth2
val paths = Config(
  loginPath = Path(List(Segment("authorize"))),
  logoutPath = Path(List(Segment("logout"))),
  tokenPath = Path(List(Segment("token"))),
)

val provider = AuthorizationCodeProvider
  .uriInstance[IO](
    server, redirect, id, Secret(secret), paths
  )(backend)

def start(session: Session): IO[String] =
  for
    state <- IO.randomUUID.map(_.toString)
    _     <- session.put(Map("state" -> state))
    link   = provider.loginLink(
               Some(state), Scope.of("read").toSet
             )
  yield link.toString

def finish(
    session: Session, callback: Uri
): IO[OAuth2TokenResponse] =
  session.take.flatMap { kept =>
    val state = callback.params.get("state")
    val code  = callback.params.get("code")

    if state.isDefined && kept.get("state") == state
    then provider.authCodeToToken[OAuth2TokenResponse](
      code.getOrElse("")
    )
    else IO.raiseError(Exception("not our sign-in"))
  }

def renew(token: String): IO[OAuth2TokenResponse] =
  provider.refreshAccessToken[OAuth2TokenResponse](
    token
  )
```

</td><td valign="top">

```scala oauth4s
def start(session: Session): IO[String] =
  for
    flow <- client.authorize(
              redirect,
              AuthorizationOptions.scoped("read"),
            )
    _    <- session.put(flow.toFields)
  yield flow.url

def finish(
    session: Session, callback: String
): IO[TokenResponse] =
  for
    kept   <- session.take
    flow   <- IO.fromEither(
                AuthorizationFlow.fromFields(kept)
                  .left.map(_.toThrowable)
              )
    tokens <- client.complete(
                flow,
                AuthorizationCallback.fromUrl(callback),
              )
  yield tokens

def renew(token: String): IO[TokenResponse] =
  client.refresh(RefreshToken(token))
```

</td></tr>
</table>

An application without server-side sessions keeps the flow in a cookie with
[FlowSeal](authorization-code.md#what-a-flow-carries).

### Asking about a token

<table>
<tr><th width="50%">sttp-oauth2</th><th width="50%">oauth4s</th></tr>
<tr><td valign="top">

```scala sttp-oauth2
val introspection = TokenIntrospection[IO](
  server.addPath("introspect"),
  NonEmptyString.unsafeFrom(id),
  Secret(secret),
)(backend)

def mayRead(token: String): IO[Boolean] =
  introspection.introspect(Secret(token)).map { seen =>
    seen.active && seen.scope.exists(
      _.value.split(" ").contains("read")
    )
  }
```

</td><td valign="top">

```scala oauth4s
def mayRead(token: String): IO[Boolean] =
  client.introspect(AccessToken(token)).map { seen =>
    seen.active &&
      seen.scope.exists(_.contains("read"))
  }
```

</td></tr>
</table>

### Sending the token with a request

`oauth4s` has no backend that adds the token. The call takes it from the source:

<table>
<tr><th width="50%">sttp-oauth2</th><th width="50%">oauth4s</th></tr>
<tr><td valign="top">

```scala sttp-oauth2
val authorized =
  SttpOauth2ClientCredentialsBackend[IO, Any](
    tokens
  )(Scope.of("read"))(backend)

def get(api: Uri): IO[Response[String]] =
  authorized.send(
    basicRequest.get(api).response(asStringAlways)
  )
```

</td><td valign="top">

```scala oauth4s
def get(api: Uri): IO[Response[String]] =
  tokens.accessToken.flatMap { token =>
    basicRequest.get(api).response(asStringAlways)
      .auth.bearer(token.value)
      .send(backend)
  }
```

</td></tr>
</table>

[A recipe](../RECIPES.md#calling-an-api-with-a-token-that-stays-fresh) adds what neither side has here: one retry with a
new token when the API answers `401`.

## Before you start

Stay with `sttp-oauth2` when one of these holds:

* You are on Scala 2.12, 2.13 or a Scala 3 before 3.9, or on Scala.js. `sttp-oauth2` is built for them, `oauth4s` for
  Scala 3.9 on the JVM.
* Your code runs on `Future`. `sttp-oauth2` takes any sttp backend, and has a token cache for `Future`. `oauth4s` runs
  on cats-effect, ZIO, Kyo, rapid, ox, or `Try` on the calling thread.
* The authorization server is reached over plain `http` inside your network. `Endpoint` accepts `http` for a loopback
  address only, and there is no switch.
* You depend on the cached introspection, or on a token cache of your own behind `ExpiringCache`. `oauth4s` caches no
  introspection, and `TokenSource` keeps its token in the memory of one process.
* You use client credentials only and all of it works. The gain is smallest there.

The move pays off when you sign users in, need OpenID Connect or the device flow, or renew users' tokens yourself.

## One client at a time

1. **Add the modules.** `oauth4s-sttp` takes the backend you have, `oauth4s-cats` or another runtime goes with it:

   ```scala
   libraryDependencies ++= Seq(
     "now.sendline" %% "oauth4s-cats" % "3.1.0",
     "now.sendline" %% "oauth4s-sttp" % "3.1.0",
   )
   ```

   Both libraries have a `Scope`, so keep the old and the new code in separate files.
2. **Copy the endpoints as full addresses.** `sttp-oauth2` builds them from a base address and the paths of `Config`,
   and `refinedInstance` uses those paths for the token address only: its login and logout links have the default ones.
   Print what it builds and copy that. For a server with a metadata document, `OAuthClient.discover` reads the
   endpoints.
3. **Keep the client authentication.** `sttp-oauth2` always sends the id and the secret in the form, which is
   `ClientAuthentication.SecretPost`. A server that allows this client only the form refuses `SecretBasic`.
4. **Move the services first.** Nothing is stored, and a mistake shows at the first request. Create one `TokenSource`
   per scope when the application starts, not one per call.
5. **Move the stored tokens next**, and keep the table: [Tokens in a database](#tokens-in-a-database).
6. **Move the sign-in in two releases**: [Sign-ins in progress](#sign-ins-in-progress).
7. **Remove `sttp-oauth2`** together with its JSON module. `oauth4s` reads the answers with a codec of its own;
   [JSON codecs](json-codecs.md) are needed only for your own types.

## What is already stored

### Sign-ins in progress

A user who left for the provider before the deploy comes back after it, and during a rolling deploy the two halves of
one sign-in can run on different versions. What the old code leaves behind is the `state` it kept.

| Started by | Finished by | What happens |
| --- | --- | --- |
| `sttp-oauth2` | `oauth4s`, the code above | `MissingField("url")`: the session has no flow |
| `sttp-oauth2` | `oauth4s`, the code below | works, with the `state` checked |
| `oauth4s` with PKCE | `sttp-oauth2` | a server that checks PKCE answers `invalid_grant`, and the user has to start again |
| `oauth4s` without PKCE | `sttp-oauth2` | works, when the old code finds the `state` |

So the first release reads both forms and leaves PKCE out:

```scala
final class FirstRelease(client: OAuthClient[IO], redirect: RedirectUri):

  def start(session: Session): IO[String] =
    for
      flow <- client.authorize(redirect, AuthorizationOptions.scoped("read").withoutPkce) // until no old instance is left
      _    <- session.put(flow.toFields)                                                  // has "state", where the old code looks
    yield flow.url

  def finish(session: Session, callback: String): IO[TokenResponse] =
    for
      kept   <- session.take
      flow   <- IO.fromEither(started(kept).left.map(_.toThrowable))
      tokens <- client.complete(flow, AuthorizationCallback.fromUrl(callback))
    yield tokens

  private def started(kept: Map[String, String]): Either[OAuthError, AuthorizationFlow] =
    kept.get("state").filter(_.nonEmpty) match
      case Some(state) if !kept.contains("url") => Right(AuthorizationFlow(url = "", State(state), redirect)) // started by sttp-oauth2
      case _                                    => AuthorizationFlow.fromFields(kept)
```

`toFields` calls the state `state`. If your old code keeps it under another name or in a cookie of its own, write it
there too in this release. The second release, once no old instance runs, removes `withoutPkce` and `started`. Do not
stop after the first one: until then your sign-in goes without PKCE.

If a few users may press the button again, skip this and release the final code at once. Three cases have no other way:

* **A sign-in without a `state`.** `loginLink()` sends an empty one, and `complete` answers `StateMismatch`. Do not work
  around it with `exchangeCode`: nothing ties such a callback to the browser.
* **A sign-in that moves to `OidcClient`.** It needs the nonce of the flow, and an old one has none. So do the providers
  built on it, such as Google and Microsoft.
* **A `state` that carries data**, such as the page to return to. `oauth4s` makes the `state` itself. The data goes to
  `flow.withAttribute` and stays on your side.

### Tokens in a database

`sttp-oauth2` reads tokens and does not write them, so the format of your table is your own, and you can keep it. A row
becomes a `TokenResponse` when it is read, and a row again when a token was renewed:

```scala
final case class TokenRow(accessToken: String, refreshToken: Option[String], scope: String, expiresAt: Option[Instant])

def restored(row: TokenRow, now: Instant): TokenResponse =
  val left = row.expiresAt.fold(Duration.Zero)(expiry => (expiry.toEpochMilli - now.toEpochMilli).millis)

  TokenResponse(AccessToken(row.accessToken), issuedAt = now)
    .withExpiresIn(Some(left)) // zero when the row does not say: the first use renews the token
    .withRefreshToken(row.refreshToken.map(RefreshToken(_)))
    .withScope(Some(Scope.parse(row.scope)))

def row(tokens: TokenResponse, requested: Scope): TokenRow =
  TokenRow(
    tokens.accessToken.value,
    tokens.refreshToken.map(_.value),
    tokens.scope.getOrElse(requested).render, // a server may leave the scope out when it granted what was asked
    tokens.expiresAt,
  )

final class UserTokens(client: OAuthClient[IO], requested: Scope, save: TokenRow => IO[Unit]):
  def of(stored: TokenRow): IO[TokenSource[IO]] = // one per user, kept: see the recipe
    IO.realTimeInstant.map(now => TokenSource.persisted(client, restored(stored, now))(renewed => save(row(renewed, requested))))
```

Because the columns stay the same, old and new instances can read each other's rows, and so can a rollback.

* **The lifetime is not the expiry.** `expiresIn` of `sttp-oauth2` counts from the answer. If you stored it without the
  time of the answer, treat the token as expired, as `restored` does.
* **Do not leave the lifetime out.** A `TokenResponse` without `expiresIn` never expires for `TokenSource`, so a dead
  token would be sent until something calls `invalidate`. Leave it out only for a token that has no refresh token and
  does not expire.
* **A stored answer of the server** is read by `TokenResponse.fromJson(document, savedAt)`. The one-argument form needs
  the `issued_at` that `oauth4s` writes, and fails with `MissingField("issued_at")` without it.
* **Rotation.** With a provider that rotates refresh tokens, two instances that renew one token at the same time can
  lose the session. This is so with either library. During a rolling deploy a lock in the database has to cover both the
  old code and the new.

[A recipe](../RECIPES.md#keeping-a-users-tokens) shows how to keep one source per user.

## What may be refused

`oauth4s` refuses some things that worked before. Look for these before the release:

| What | What you see | What to do |
| --- | --- | --- |
| an endpoint with `http` on another host | `Endpoint(…)` throws when the client is built | use `https` |
| a token endpoint that redirects | `UnexpectedStatus(307, …)` | write the address it redirects to; `sttp-oauth2` followed it and sent the secret along |
| a callback from another issuer, or without `iss` when the metadata promises it | `IssuerMismatch`, with `discover` or an issuer in the configuration | compare the issuer with the server's |
| the PKCE parameters, at a provider that does not accept them | an error of the provider | `withoutPkce` |

## The calls

| `sttp-oauth2` | `oauth4s` |
| --- | --- |
| `Secret(value)` | `ClientSecret`, `AccessToken`, `RefreshToken`, a type for each |
| `Scope.of("read")`, an `Option` | `Scope.of("read")` |
| `Scope.of("read write")` | `Scope.of("read", "write")` or `Scope.parse("read write")` |
| `AccessTokenProvider(…).requestToken(scope)` | `client.clientCredentials(scope)` |
| `ClientCredentials.requestToken(…)`, an `Either` | `client.clientCredentials(scope).attempt` |
| `CachingAccessTokenProvider` | `TokenSource.clientCredentials(client, scope)` |
| `SttpOauth2ClientCredentialsBackend` | `tokens.accessToken`, then the request |
| `provider.loginLink(state, scopes)` | `client.authorize(redirect, options)` and `flow.url` |
| `provider.authCodeToToken[A](code)` | `client.complete(flow, callback)` |
| `provider.refreshAccessToken[A](token)` | `client.refresh(token)`, or `TokenSource.persisted` |
| `ScopeSelection.OverrideWith(scopes)` | `client.refresh(token, scope)` |
| `provider.logoutLink(…)` | `OidcClient.logoutUrl(…)`, which sends `post_logout_redirect_uri` and not `redirect_uri` |
| `TokenIntrospection(…).introspect(token)` | `client.introspect(token)` |
| `UserInfoProvider(…).userInfo(token)` | `OidcClient.userInfo(tokens)`, or `client.resource(endpoint, token)` for any address |
| a token type of your own with a `JsonDecoder` | `tokens.idToken`, `tokens.raw` |

There is no method for the password grant, which RFC 9700 tells clients not to use. While you still need it:

```scala
def password(client: OAuthClient[IO], user: String, password: String): IO[TokenResponse] =
  client.requestToken(GrantType.Other("password"), Seq("username" -> user, "password" -> password, "scope" -> "read"))
```

Errors change type, so a handler written for the old ones compiles and no longer matches:

| `sttp-oauth2` | `oauth4s`, in `OAuthException.error` |
| --- | --- |
| `OAuth2Exception(OAuth2ErrorResponse(InvalidGrant, …))` | `Rejected(ErrorCode.InvalidGrant, …)` |
| `OAuth2Exception(UnknownOAuth2Error(code, …))` | `Rejected(ErrorCode.Other(code), …)`, or a code `oauth4s` knows |
| `RuntimeException` with the body, from the code exchange and the refresh | `Rejected`, or `UnexpectedStatus` |
| `OAuth2Exception(HttpClientError(…))` | `UnexpectedStatus`, or `MalformedResponse` for a `2xx` that cannot be read |
| `JsonDecoder.Error` | `MalformedResponse`, `MissingField` |
| `SttpClientException` | `Transport(cause)`, where the cause is what sttp had wrapped |

## What behaves differently

* **When a token is renewed.** The cache of `sttp-oauth2` serves a token until it expires. `TokenSource` renews it a
  minute earlier, or after four fifths of a life shorter than five minutes. If that renewal fails, it serves the old
  token while it is valid.
* **`expiresIn` of a cached token.** `sttp-oauth2` returns the time that is left. `oauth4s` returns the whole lifetime;
  use `expiresAt`.
* **An answer without `expires_in`.** For client credentials `sttp-oauth2` fails. `oauth4s` accepts it, and
  `TokenSource` then keeps the token until `invalidate`, so call it when the API answers `401`.
* **An answer without `scope`.** RFC 6749 allows it when the scope is the one you asked for. `OAuth2TokenResponse`
  cannot be read without it. `TokenResponse.scope` is `None`, which does not mean that nothing was granted.
* **A narrower scope on refresh.** `sttp-oauth2` sends it as `scopes`, which is not the parameter of RFC 6749, so a
  server may have ignored it. `oauth4s` sends `scope`, and the renewed token may now have fewer rights.
* **A refresh without a new refresh token.** Both return `None`. `TokenSource` keeps the old one; after `client.refresh`
  that is up to you.
* **An error in a `200`.** `oauth4s` reads an error document with any status. In `sttp-oauth2` it is a decoding error.
* **The timeout.** 30 seconds in place of the minute that is sttp's default; `SttpHttpClient(backend, timeout)` changes
  it.

## Tests

`SttpHttpClient` takes any backend, so a stub backend of sttp can stay. The answer below has every field that either
library reads:

```scala
val stub: Backend[IO] =
  HttpClientCatsBackend.stub[IO].whenAnyRequest.thenRespondAdjust("""{"access_token":"a-1","token_type":"Bearer","expires_in":3600,"scope":"read"}""")
```

For a whole sign-in, `FakeAuthorizationServer` from `oauth4s-testkit` checks PKCE, takes a code once and rotates refresh
tokens. It is an HTTP server on a loopback port, so the old code can run against it too: start a sign-in with one
version of your code and finish it with the other before you deploy. See [Testing](testing.md).

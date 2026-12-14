# Recipes

[← back to the README](README.md)

Answers to what wiring a service asks for once the [quick start](README.md#quick-start) runs. Every Scala block on this
page is copied from an example the integration tests compile, and `RecipesItSpec` runs the ones that do something
against an authorization server on a loopback port, so the page keeps up with the library.

* [Keeping the flow between two requests](#keeping-the-flow-between-two-requests)
* [Calling an API with a token that stays fresh](#calling-an-api-with-a-token-that-stays-fresh)
* [Keeping a user's tokens](#keeping-a-users-tokens)
* [Protecting your own API](#protecting-your-own-api)
* [A provider of your own](#a-provider-of-your-own)
* [Sign in with Apple, from the key file](#sign-in-with-apple-from-the-key-file)

## Keeping the flow between two requests

`authorize` and `login` happen in two different HTTP requests, and the flow has to get from one to the other **in the
same browser**. The `state` alone does not prove that: it is in the address an attacker can send to a victim, and a map
keyed by it would sign the victim in to the attacker's account. A cookie proves it, and `FlowSeal` makes the flow fit to
be one — encrypted and authenticated with AES-256-GCM, and refused when it is older than ten minutes:

```scala
final class SignIn(provider: Provider[IO], redirect: RedirectUri, seal: FlowSeal):

  def begin(returnTo: String): IO[(String, String)] = // the address for the browser, and the value of its cookie
    for
      flow   <- provider.authorize(redirect)
      cookie <- seal.seal[IO](flow.withAttribute("returnTo", returnTo))
    yield (flow.url, cookie)

  def finish(cookie: Option[String], callback: AuthorizationCallback): IO[(Login, String)] =
    for
      sealedFlow <- IO.fromOption(cookie)(IllegalStateException("no sign-in was started in this browser"))
      flow       <- seal.open[IO](sealedFlow)
      login      <- provider.login(flow, callback)
    yield (login, flow.attribute("returnTo").getOrElse("/"))
```

`begin` gives the address for a redirect and the value of the cookie; `finish` takes the value back. Around it:

- Set the cookie `HttpOnly`, `Secure`, `SameSite=Lax`, with the callback's path and a `Max-Age` of ten minutes. Apple
  answers with a cross-site `POST`, on which a `Lax` cookie is not sent: its cookie needs `SameSite=None`.
- Clear the cookie in the response to the callback, whether the sign-in succeeded or not. A sealed flow can be opened
  more than once until it is too old; what stops a replay is that the provider takes a code once.
- One cookie holds one flow. If users start a sign-in in two tabs, put a hash of the `state` in the cookie's name and
  pick by the `state` of the callback.
- Check `returnTo` before you redirect to it: a path of your own, not an address. The seal proves that your service
  wrote it, not that it was a good idea.
- Make the key once with `FlowSeal.generateKey` and keep it with the other secrets. Every instance needs the same one.

A service with server-side sessions needs no seal: store `flow.toFields` in the session of the browser, with an expiry
and under the `state`, take it out as you read it, and give it to `AuthorizationFlow.fromFields`.

## Calling an API with a token that stays fresh

`TokenSource` renews a token a minute before it expires. A token can also stop working early — revoked, or the
resource server restarted with new keys — and then the API says so with a `401`:

```scala
def withToken[A](tokens: TokenSource[IO])(call: AccessToken => IO[Either[Int, A]]): IO[A] =
  tokens.accessToken.flatMap { token =>
    call(token).flatMap {
      case Left(401) => tokens.invalidate(token) >> tokens.accessToken.flatMap(call) // revoked early: one more try
      case answer    => IO.pure(answer)
    }
  }
    .flatMap(answer => IO.fromEither(answer.left.map(status => IllegalStateException(s"the API answered HTTP $status"))))
```

`invalidate` is told which token was refused. When ten requests fail with the same one, the first renews it and the
other nine find the new one. One retry, not a loop: a second `401` with a token issued a moment ago is not an expiry, it
is a permission problem. The call runs twice, so it has to be one that a refused request leaves untouched, which is what
a `401` promises for most APIs, or safe to repeat.

## Keeping a user's tokens

A user's access token outlives the request that obtained it. Store the token response, and let one `TokenSource` per
user decide whether it still serves:

```scala
final class Sessions(
    client: OAuthClient[IO],
    load: String => IO[Option[String]],
    save: (String, String) => IO[Unit],
    sources: Ref[IO, Map[String, TokenSource[IO]]],
):

  def signedIn(user: String, tokens: TokenResponse): IO[Unit] =
    save(user, tokens.asJson.noSpaces) >> sources.update(_ - user)

  def accessToken(user: String): IO[Option[AccessToken]] =
    sources.get.map(_.get(user)).flatMap {
      case Some(source) => source.accessToken.map(Some(_))
      case None         =>
        load(user).flatMap {
          case None       => IO.none
          case Some(text) => IO.fromEither(decode[TokenResponse](text)).flatMap(opened(user, _)).flatMap(_.accessToken).map(Some(_))
        }
    }

  private def opened(user: String, stored: TokenResponse): IO[TokenSource[IO]] =
    val source = TokenSource.persisted(client, stored)(renewed => save(user, renewed.asJson.noSpaces))

    sources.modify(open => open.get(user).fold((open.updated(user, source), source))(first => (open, first)))

object Sessions:
  def of(client: OAuthClient[IO], load: String => IO[Option[String]], save: (String, String) => IO[Unit]): IO[Sessions] =
    Ref.of[IO, Map[String, TokenSource[IO]]](Map.empty).map(Sessions(client, load, save, _))
```

The stored document keeps `issued_at`, so `expiresAt` is still right after a restart. `TokenSource.persisted` saves a
renewed token before it hands it out: with a provider that rotates refresh tokens — Strava, VK ID, Microsoft — the old
one is already dead, and a crash between the two would lose the user's session. When `save`
fails, the renewed token is held back, and the next call saves it again without asking the server for another.

- **One source per user**, which is what the map is for. A new source for each request would renew the same refresh token
  several times at once, and a provider may answer that by revoking the whole session. In a real service the map is a
  cache with a size and an expiry.
- **Several instances of the service** need a lock around the renewal, in the store that holds the token.
- A refresh token is a credential. Encrypt the column.

## Protecting your own API

The other side of OAuth: your service is the resource server, and it has to decide whether the bearer token on a
request is good. `oauth4s-jwt` is enough for that:

```scala
enum Refusal(val status: Int):
  case NoToken                           extends Refusal(401)
  case InvalidToken(error: JwtException) extends Refusal(401) // for your log; the caller is told "invalid_token" and no more
  case InsufficientScope(scope: String)  extends Refusal(403)
  case KeysUnavailable(error: Throwable) extends Refusal(503) // our trouble, not the caller's: a retry may work

final class Guard(keys: JwksSource[IO], rules: JwtValidation):

  def allow(authorization: Option[String], scope: String): IO[Either[Refusal, Jwt]] =
    authorization.collect { case s"Bearer $token" => token } match
      case None        => IO.pure(Left(Refusal.NoToken))
      case Some(token) =>
        JwtVerifier.verify[IO](token, keys, rules).attempt.map {
          case Right(jwt) if granted(jwt).contains(scope) => Right(jwt)
          case Right(_)                                   => Left(Refusal.InsufficientScope(scope))
          case Left(refused: JwtException)                => Left(Refusal.InvalidToken(refused))
          case Left(other)                                => Left(Refusal.KeysUnavailable(other))
        }

  private def granted(jwt: Jwt): Scope = Scope.parse(jwt.claims.string("scope").getOrElse(""))

object Guard:
  def of(issuer: String, audience: String, jwks: Endpoint)(using HttpClient[IO]): Guard =
    Guard(JwksSource.remote[IO](jwks), JwtValidation.accessToken(issuer, audience))
```

`JwtValidation.accessToken` is the profile of RFC 9068: the issuer, the audience of your API, `typ: at+jwt`, and the
claims an access token must have. The type is what keeps an ID token of the same issuer out. An authorization server that
does not follow the RFC — many do not set the type — needs `JwtValidation.of(issuer, audience)` and a check that tells its
access tokens from its ID tokens, for instance `withRequired("scope")` and a `withCheck` on the claim it uses. Whether the
scope is a `scope` string or a `scp` array differs too, so look at a token of yours before copying the last lines.

The four refusals are four different answers. Keys that cannot be read are your service's trouble, so the caller gets a
`503` and may try again; the exceptions inside are for your log, not for the response.

This works for access tokens that are JWTs. For opaque tokens the answer is `client.introspect(token)`, which asks the
authorization server on every call — cache the answer for a few seconds if the endpoint is not free.

## A provider of your own

Eight providers are in the box. Any other OAuth 2.0 server is a configuration and a function from its profile document
to a `UserProfile`:

```scala
object GitHub:
  val Authorization: Endpoint = Endpoint("https://github.com/login/oauth/authorize")
  val Token: Endpoint         = Endpoint("https://github.com/login/oauth/access_token")
  val User: Endpoint          = Endpoint("https://api.github.com/user")

  def apply(clientId: ClientId, clientSecret: ClientSecret)(using HttpClient[IO]): Provider[IO] =
    val config = OAuthClientConfig(clientId, ClientAuthentication.SecretPost(clientSecret), Endpoints.of(Authorization, Token))
      .withScope(Scope.of("read:user", "user:email"))
      .withUserAgent("my-service") // GitHub's API refuses a request without one

    Provider.oauth("github", OAuthClient[IO](config), User) { json =>
      json.long("id").toRight(OAuthError.MissingField("id")).map { id =>
        UserProfile("github", id.toString, json)
          .withName(json.string("name"))
          .withUsername(json.string("login"))
          .withEmail(json.string("email"))
          .withPicture(json.string("avatar_url"))
      }
    }
```

`Provider.oauth` keeps PKCE on. A server that rejects the PKCE parameters outright is rare; for one, start the flow
with `AuthorizationOptions.default.withoutPkce`.

Any OpenID Connect issuer — Keycloak, Auth0, Okta, Authentik, your own — needs no profile function at all, because the
UserInfo response is standard:

```scala
def keycloak(clientId: ClientId, clientSecret: ClientSecret)(using HttpClient[IO]): IO[Provider[IO]] =
  OidcClient
    .discover[IO](Issuer("https://sso.example.com/realms/main"), clientId, ClientAuthentication.SecretBasic(clientSecret))
    .map(Provider.oidc("keycloak", _)) // the profile is the UserInfo response
```

If the provider turns out to deviate in a way `OAuthClientConfig` cannot express, that is a
[missing knob](DESIGN.md#a-provider-is-a-configuration-and-its-exceptions), and an issue is welcome.

## Sign in with Apple, from the key file

Apple gives you a `.p8` file once. It is a PKCS#8 EC private key:

```scala
def apple(p8: Path)(using HttpClient[IO]): IO[Provider[IO]] =
  for
    pem <- IO.blocking(Files.readString(p8))
    key <- IO.fromEither(JwtSigner.privateKey(pem, "EC").left.map(_.toThrowable))
  yield Apple[IO](ClientId("com.example.web"), "TEAM123456", "KEY1234567", key) // Services ID, Team ID, Key ID
```

Three things about Apple that are not in the code:

- The callback is a `POST`, so the route that receives it reads a form: `provider.login(flow, AuthorizationCallback.fromForm(body))`.
  A cookie with `SameSite=Lax` is not sent on that request, so the flow's cookie needs `SameSite=None; Secure`, and so
  does the session cookie of a server that keeps flows itself.
- The user's name arrives only on their first sign-in, in the `user` field of that form. `login` reads it into the
  profile; store it then, because Apple will not send it again. It went through the browser, so treat it as something the
  user typed.
- The email may be a relay address at `privaterelay.appleid.com`. It is stable for your application and accepts mail
  only from the domains you registered with Apple.

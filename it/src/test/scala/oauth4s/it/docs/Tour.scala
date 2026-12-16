package oauth4s.it.docs.tour

import cats.effect.IO

import oauth4s.*
import oauth4s.http.HttpClient
import oauth4s.providers.Login
import oauth4s.oidc.OidcClient
import oauth4s.http.jdk.JdkHttpClient
import oauth4s.testkit.FakeAuthorizationServer
import oauth4s.jwt.{JwksSource, JwtValidation, JwtVerifier}

import oauth4s.runtime.cats.CatsInstances.given

given HttpClient[IO] = JdkHttpClient[IO]()

val sso: IO[OidcClient[IO]] =
  OidcClient.discover[IO](Issuer("https://sso.example.com"), ClientId("client-1"), ClientAuthentication.SecretBasic(ClientSecret("…")))

final class Invoices(client: OAuthClient[IO]):
  private val tokens = TokenSource.clientCredentials(client, Scope.of("invoices:read"))

  def all(fetch: AccessToken => IO[List[String]]): IO[List[String]] = tokens.accessToken.flatMap(fetch)

val keys  = JwksSource.remote[IO](Endpoint("https://auth.example.com/jwks"))
val rules = JwtValidation.accessToken(issuer = "https://auth.example.com", audience = "https://api.example.com")

def caller(bearer: String): IO[Option[String]] = JwtVerifier.verify[IO](bearer, keys, rules).map(_.claims.subject)

def answer(signIn: IO[Login]): IO[String] =
  signIn.attempt.map {
    case Right(login)                    => s"signed in as ${login.profile.id}"
    case Left(refusal: OAuth4sException) => refusal.error.message // safe to log and to show
    case Left(_)                         => "something else went wrong"
  }

def signedIn(server: FakeAuthorizationServer, client: OidcClient[IO], redirect: RedirectUri): IO[String] =
  for
    flow   <- client.authorize(redirect)
    tokens <- client.complete(flow, AuthorizationCallback.fromUrl(server.approve(flow.url)))
  yield tokens.subject

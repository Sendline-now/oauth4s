package oauth4s.it.docs.sttpoauth2

import cats.effect.IO

trait Session:
  def put(fields: Map[String, String]): IO[Unit]
  def take: IO[Map[String, String]]

// format: off
object Before:
  import sttp.client4.*
  import sttp.model.Uri
  import eu.timepit.refined.types.string.NonEmptyString
  import org.polyvariant.sttp.oauth2.*
  import org.polyvariant.sttp.oauth2.common.Scope
  import org.polyvariant.sttp.oauth2.cache.cats.CachingAccessTokenProvider
  import org.polyvariant.sttp.oauth2.AuthorizationCodeProvider.Config
  import org.polyvariant.sttp.oauth2.AuthorizationCodeProvider.Config.{Path, Segment}
  import org.polyvariant.sttp.oauth2.json.circe.instances.*

  final class Service(server: Uri, id: String, secret: String, backend: Backend[IO]):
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
  end Service

  final class SignIn(server: Uri, redirect: Uri, id: String, secret: String, backend: Backend[IO]):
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
  end SignIn

  final class Checks(server: Uri, id: String, secret: String, backend: Backend[IO]):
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
  end Checks

  final class Api(tokens: AccessTokenProvider[IO], backend: Backend[IO]):
    val authorized =
      SttpOauth2ClientCredentialsBackend[IO, Any](
        tokens
      )(Scope.of("read"))(backend)

    def get(api: Uri): IO[Response[String]] =
      authorized.send(
        basicRequest.get(api).response(asStringAlways)
      )
  end Api
end Before

object After:
  import sttp.model.Uri
  import sttp.client4.{asStringAlways, basicRequest, Backend, Response}

  import oauth4s.*
  import oauth4s.http.HttpClient
  import oauth4s.http.sttp.SttpHttpClient

  import oauth4s.runtime.cats.CatsInstances.given

  def client(server: String, id: String, secret: String, backend: Backend[IO]): OAuthClient[IO] =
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

    client
  end client

  final class Service(client: OAuthClient[IO]):
    val tokens: TokenSource[IO] =
      TokenSource.clientCredentials(
        client, Scope.of("read")
      )

    def bearer: IO[String] =
      tokens.accessToken.map(_.value)
  end Service

  final class SignIn(client: OAuthClient[IO], redirect: RedirectUri):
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
  end SignIn

  final class Checks(client: OAuthClient[IO]):
    def mayRead(token: String): IO[Boolean] =
      client.introspect(AccessToken(token)).map { seen =>
        seen.active &&
          seen.scope.exists(_.contains("read"))
      }
  end Checks

  final class Api(tokens: TokenSource[IO], backend: Backend[IO]):
    def get(api: Uri): IO[Response[String]] =
      tokens.accessToken.flatMap { token =>
        basicRequest.get(api).response(asStringAlways)
          .auth.bearer(token.value)
          .send(backend)
      }
  end Api
end After

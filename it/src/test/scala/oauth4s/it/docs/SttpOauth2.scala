package oauth4s.it.docs.sttpoauth2

import java.time.Instant

import scala.concurrent.duration.*

import cats.effect.IO
import sttp.model.Uri
import sttp.client4.Backend
import eu.timepit.refined.types.string.NonEmptyString
import sttp.client4.httpclient.cats.HttpClientCatsBackend
import org.polyvariant.sttp.oauth2.{AccessTokenProvider, Secret}
import org.polyvariant.sttp.oauth2.json.circe.instances.*

import oauth4s.*
import oauth4s.json.Json
import oauth4s.http.HttpClient
import oauth4s.http.sttp.SttpHttpClient

import oauth4s.runtime.cats.CatsInstances.given

def both(tokenUrl: String, id: String, secret: String, backend: Backend[IO]): (AccessTokenProvider[IO], TokenSource[IO]) =
  given HttpClient[IO] = SttpHttpClient(backend) // the same backend for both

  val before = AccessTokenProvider[IO](Uri.unsafeParse(tokenUrl), NonEmptyString.unsafeFrom(id), Secret(secret))(backend)
  val config = OAuthClientConfig(ClientId(id), ClientAuthentication.SecretPost(ClientSecret(secret)), Endpoints.of(Endpoint(tokenUrl)))

  (before, TokenSource.clientCredentials(OAuthClient[IO](config)))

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

def fromDocument(stored: Json, savedAt: Instant): Either[OAuthError, TokenResponse] = TokenResponse.fromJson(stored, savedAt)

def password(client: OAuthClient[IO], user: String, password: String): IO[TokenResponse] =
  client.requestToken(GrantType.Other("password"), Seq("username" -> user, "password" -> password, "scope" -> "read"))

val stub: Backend[IO] =
  HttpClientCatsBackend.stub[IO].whenAnyRequest.thenRespondAdjust("""{"access_token":"a-1","token_type":"Bearer","expires_in":3600,"scope":"read"}""")

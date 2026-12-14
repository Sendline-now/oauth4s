package oauth4s

import scala.concurrent.duration.{FiniteDuration, SECONDS}

import oauth4s.internal.{CachedTokenSource, Renewal}

trait TokenSource[F[*]]:
  def token: F[TokenResponse]
  def accessToken: F[AccessToken]
  def invalidate(token: AccessToken): F[Unit]

object TokenSource:
  val DefaultLeeway: FiniteDuration = FiniteDuration(60, SECONDS)

  def clientCredentials[F[*]](client: OAuthClient[F], scope: Scope = Scope.empty, leeway: FiniteDuration = DefaultLeeway)(using F: Effect[F]): TokenSource[F] =
    CachedTokenSource(None, leeway, Renewal.always(client.clientCredentials(scope)))(_ => F.unit)

  def refreshing[F[*]](client: OAuthClient[F], initial: TokenResponse, leeway: FiniteDuration = DefaultLeeway)(using F: Effect[F]): TokenSource[F] =
    persisted(client, initial, leeway)(_ => F.unit)

  def persisted[F[*]](client: OAuthClient[F], initial: TokenResponse, leeway: FiniteDuration = DefaultLeeway)(save: TokenResponse => F[Unit])(using
      Effect[F]
  ): TokenSource[F] =
    CachedTokenSource(Some(initial), leeway, Renewal.refreshing(client))(save)

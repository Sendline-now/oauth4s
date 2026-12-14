package oauth4s.internal

import oauth4s.{Effect, OAuthClient, OAuthError, TokenResponse}

private[oauth4s] trait Renewal[F[*]]:
  def isPossible(held: Option[TokenResponse]): Boolean
  def obtain(held: Option[TokenResponse]): F[TokenResponse]

private[oauth4s] object Renewal:

  def always[F[*]](request: => F[TokenResponse]): Renewal[F] = new Renewal[F]:
    def isPossible(held: Option[TokenResponse]): Boolean      = true
    def obtain(held: Option[TokenResponse]): F[TokenResponse] = request

  def refreshing[F[*]](client: OAuthClient[F])(using Effect[F]): Renewal[F] = new Renewal[F]:
    def isPossible(held: Option[TokenResponse]): Boolean      = held.exists(_.refreshToken.isDefined)
    def obtain(held: Option[TokenResponse]): F[TokenResponse] =
      held.flatMap(_.refreshToken).fold(Requests.fail[F, TokenResponse](OAuthError.TokenExpired))(client.refresh(_))

package oauth4s.it.docs.recipes.guard

import cats.effect.IO

import oauth4s.http.HttpClient
import oauth4s.{Endpoint, Scope}
import oauth4s.jwt.{JwksSource, Jwt, JwtException, JwtValidation, JwtVerifier}

import oauth4s.runtime.cats.CatsInstances.given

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

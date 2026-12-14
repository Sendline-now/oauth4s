package oauth4s.it.docs.errors

import cats.effect.IO

import oauth4s.*
import oauth4s.oidc.{OidcClient, OidcTokens}

def renewed(client: OAuthClient[IO], token: RefreshToken): IO[Option[TokenResponse]] =
  client.refresh(token).map(Option(_)).recoverWith { case failure: OAuthException =>
    failure.error match
      case OAuthError.Rejected(ErrorCode.InvalidGrant, _, _) => IO.none              // revoked or expired: sign in again
      case OAuthError.Transport(cause)                       => IO.raiseError(cause) // the network: safe to try again
      case _                                                 => IO.raiseError(failure)
  }

def signedIn(oidc: OidcClient[IO], flow: AuthorizationFlow, callback: AuthorizationCallback): IO[Either[String, OidcTokens]] =
  oidc.complete(flow, callback).attempt.map {
    case Right(tokens)                   => Right(tokens)
    case Left(refusal: OAuth4sException) => Left(refusal.error.message) // an OAuthError or a JwtError: both have a message
    case Left(_)                         => Left("something else went wrong")
  }

def logged(failure: OAuthError): String =
  failure.details // the message with what the server wrote: for a log you trust, never for the user

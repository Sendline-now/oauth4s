package oauth4s.jwt.internal

import java.time.Instant
import java.util.concurrent.atomic.AtomicReference

import scala.concurrent.duration.{FiniteDuration, SECONDS}

import oauth4s.json.JsonCodec
import oauth4s.jwt.{Jwks, JwksSource}
import oauth4s.{Effect, Endpoint, OAuthError}
import oauth4s.http.{HttpClient, HttpHeaders}
import oauth4s.internal.{Requests, Responses, SingleFlight}

private[jwt] final class RemoteJwksSource[F[*]](
    endpoint: Endpoint,
    lifetime: FiniteDuration,
    cooldown: FiniteDuration,
)(using F: Effect[F], http: HttpClient[F], codec: JsonCodec)
    extends JwksSource[F]:
  import RemoteJwksSource.{Failure, Fetched, RetryPause}

  private val fetched = AtomicReference[Option[Fetched]](None)
  private val failed  = AtomicReference[Option[Failure]](None)
  private val flight  = SingleFlight[F, Jwks](fetch)

  def keys: F[Jwks] = within(lifetime)

  def refreshed: F[Jwks] = within(cooldown)

  private def within(age: FiniteDuration): F[Jwks] = settled(age)(flight.join)

  private def fetch: F[Jwks] = settled(lifetime.min(cooldown))(fetchNow)

  private def settled(age: FiniteDuration)(otherwise: => F[Jwks]): F[Jwks] =
    F.flatMap(F.realTime) { now =>
      (fetched.get, failed.get) match
        case (Some(held), _) if isRecent(held.at, age, now)        => F.pure(held.jwks)
        case (_, Some(last)) if isRecent(last.at, RetryPause, now) => F.raiseError(last.error)
        case _                                                     => otherwise
    }

  private def fetchNow: F[Jwks] =
    F.flatMap(F.attempt(download)) { outcome =>
      F.flatMap(F.realTime) { now =>
        outcome match
          case Right(jwks) =>
            fetched.set(Some(Fetched(jwks, now)))
            failed.set(None)
            F.pure(jwks)
          case Left(error) =>
            failed.set(Some(Failure(error, now)))
            F.raiseError(error)
      }
    }

  private def download: F[Jwks] =
    F.flatMap(Requests.get(endpoint.value, Nil, HttpHeaders.empty)) { response =>
      Requests.lift(Responses.decode(response)(json => Jwks.fromJson(json).left.map(error => OAuthError.MalformedResponse(error.message))))
    }

  private def isRecent(moment: Instant, age: FiniteDuration, now: Instant): Boolean = now.isBefore(moment.plusMillis(age.toMillis))

private[jwt] object RemoteJwksSource:
  private val RetryPause = FiniteDuration(5, SECONDS)

  private final case class Fetched(jwks: Jwks, at: Instant)

  private final case class Failure(error: Throwable, at: Instant)

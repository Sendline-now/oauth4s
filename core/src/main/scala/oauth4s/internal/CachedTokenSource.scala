package oauth4s.internal

import java.time.Instant
import java.util.concurrent.atomic.AtomicReference

import scala.concurrent.duration.FiniteDuration

import oauth4s.{AccessToken, Effect, TokenResponse, TokenSource}

private[oauth4s] final class CachedTokenSource[F[*]](
    initial: Option[TokenResponse],
    leeway: FiniteDuration,
    renewal: Renewal[F],
)(save: TokenResponse => F[Unit])(using F: Effect[F])
    extends TokenSource[F]:

  private val cached = AtomicReference(CachedTokenSource.Held(initial, refused = false, unsaved = false))
  private val flight = SingleFlight[F, TokenResponse](renewed)

  def token: F[TokenResponse] =
    F.flatMap(F.realTime) { now =>
      val held = cached.get

      fresh(held, now) match
        case Some(current) => F.pure(current)
        case None          => F.handleErrorWith(flight.join)(error => held.valid(now).fold(F.raiseError[TokenResponse](error))(F.pure))
    }

  def accessToken: F[AccessToken] = F.flatMap(token)(current => Requests.lift(current.bearer))

  def invalidate(token: AccessToken): F[Unit] =
    F.delay {
      cached.updateAndGet { held =>
        if held.token.exists(_.accessToken == token)
        then held.copy(refused = true)
        else held
      }: Unit
    }

  private def renewed: F[TokenResponse] =
    F.flatMap(F.realTime) { now =>
      val held = cached.get

      held.token.filter(_ => held.unsaved) match
        case Some(pending) => F.flatMap(saved(pending))(_ => renewed)
        case None          => fresh(held, now).fold(obtained(held))(F.pure)
    }

  private def obtained(held: CachedTokenSource.Held): F[TokenResponse] =
    F.flatMap(renewal.obtain(held.token)) { answer =>
      val kept = answer.withRefreshToken(answer.refreshToken.orElse(held.token.flatMap(_.refreshToken)))

      cached.set(CachedTokenSource.Held(Some(kept), refused = false, unsaved = true))
      F.map(saved(kept))(_ => kept)
    }

  private def saved(token: TokenResponse): F[Unit] =
    F.map(F.suspend(save(token)))(_ => cached.updateAndGet(_.copy(unsaved = false)): Unit)

  private def fresh(held: CachedTokenSource.Held, now: Instant): Option[TokenResponse] =
    if renewal.isPossible(held.token)
    then held.valid(now).filterNot(token => token.expiresWithin(CachedTokenSource.early(token, leeway), now))
    else held.valid(now)

private[oauth4s] object CachedTokenSource:
  private val LeewayShare = 5

  final case class Held(token: Option[TokenResponse], refused: Boolean, unsaved: Boolean):
    def valid(now: Instant): Option[TokenResponse] = token.filterNot(held => refused || unsaved || held.isExpired(now))

  private def early(token: TokenResponse, leeway: FiniteDuration): FiniteDuration =
    token.expiresIn.fold(leeway)(lifetime => leeway.min(lifetime / LeewayShare))

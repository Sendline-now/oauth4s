package oauth4s.internal

import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.{AtomicBoolean, AtomicReference}

import oauth4s.Effect

private[oauth4s] final class SingleFlight[F[*], A](action: => F[A])(using F: Effect[F]):
  private val current = AtomicReference[SingleFlight.Flight[A]](null)

  def join: F[A] =
    F.suspend {
      val flight = SingleFlight.joined(current)

      F.flatMap(Effect.background(started(flight))(landed(flight)))(_ => F.fromCompletableFuture(flight.view))
    }

  private def started(flight: SingleFlight.Flight[A]): F[Option[A]] =
    F.suspend {
      if flight.claim()
      then F.map(action)(Some(_))
      else F.pure(None)
    }

  private def landed(flight: SingleFlight.Flight[A])(outcome: Either[Throwable, Option[A]]): Unit =
    outcome match
      case Right(None)    => ()
      case Right(Some(a)) =>
        current.compareAndSet(flight, null): Unit
        flight.result.complete(a): Unit
      case Left(error)    =>
        current.compareAndSet(flight, null): Unit
        flight.result.completeExceptionally(error): Unit

private[oauth4s] object SingleFlight:

  final class Flight[A]:
    val result: CompletableFuture[A] = CompletableFuture[A]()

    private val claimed = AtomicBoolean(false)

    def claim(): Boolean = claimed.compareAndSet(false, true)

    def view: CompletableFuture[A] =
      val seen = CompletableFuture[A]()

      result.whenComplete { (value, error) =>
        if error == null
        then seen.complete(value): Unit
        else seen.completeExceptionally(error): Unit
      }: Unit

      seen
    end view

  private def joined[A](current: AtomicReference[Flight[A]]): Flight[A] =
    val fresh  = Flight[A]()
    val flying = current.compareAndExchange(null, fresh)

    if flying == null
    then fresh
    else flying

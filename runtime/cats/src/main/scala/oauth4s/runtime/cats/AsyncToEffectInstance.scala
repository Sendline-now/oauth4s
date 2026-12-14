package oauth4s.runtime.cats

import java.time.Instant
import java.util.concurrent.{CancellationException, CompletableFuture}

import scala.concurrent.duration.FiniteDuration

import cats.effect.kernel.{Async, Outcome}

import oauth4s.Effect

trait AsyncToEffectInstance:
  given asyncEffect: [F[*]] => (F: Async[F]) => Effect[F] = new Effect[F]:
    def pure[A](a: A): F[A]                                      = F.pure(a)
    def delay[A](a: => A): F[A]                                  = F.delay(a)
    def map[A, B](fa: F[A])(f: A => B): F[B]                     = F.map(fa)(f)
    def flatMap[A, B](fa: F[A])(f: A => F[B]): F[B]              = F.flatMap(fa)(f)
    def raiseError[A](error: Throwable): F[A]                    = F.raiseError(error)
    def handleErrorWith[A](fa: F[A])(f: Throwable => F[A]): F[A] = F.handleErrorWith(fa)(f)
    def sleep(duration: FiniteDuration): F[Unit]                 = F.sleep(duration)

    def background[A](fa: => F[A])(done: Either[Throwable, A] => Unit): F[Unit] =
      val observed = F.guaranteeCase(F.defer(fa)) {
        case Outcome.Succeeded(result) => F.flatMap(result)(a => F.delay(done(Right(a))))
        case Outcome.Errored(error)    => F.delay(done(Left(error)))
        case Outcome.Canceled()        => F.delay(done(Left(CancellationException("the shared request was cancelled"))))
      }

      F.void(F.start(F.attempt(observed)))
    end background

    override def realTime: F[Instant]                          = F.realTimeInstant
    override def blocking[A](a: => A): F[A]                    = F.blocking(a)
    override def suspend[A](fa: => F[A]): F[A]                 = F.defer(fa)
    override def attempt[A](fa: F[A]): F[Either[Throwable, A]] = F.attempt(fa)

    override def fromCompletableFuture[A](future: => CompletableFuture[A]): F[A] = F.fromCompletableFuture(F.delay(future))

object AsyncToEffectInstance extends AsyncToEffectInstance

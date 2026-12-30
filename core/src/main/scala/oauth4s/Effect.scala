package oauth4s

import java.util.concurrent.{CancellationException, CompletableFuture, ExecutionException}

import scala.annotation.tailrec
import scala.util.{Failure, Success, Try}
import scala.concurrent.duration.FiniteDuration

import bridge4s.{ExitCase, Fiber}

type Effect[F[*]] = bridge4s.AsyncEffect[F]

object Effect:
  inline def apply[F[*]](using F: Effect[F]): F.type = F

  def fromEither[F[*], A](either: Either[Throwable, A])(using F: Effect[F]): F[A] = F.fromEither(either)

  private[oauth4s] def background[F[*], A](fa: => F[A])(done: Either[Throwable, A] => Unit)(using F: Effect[F]): F[Unit] =
    try
      val reported = F.flatMap(F.attemptAll(F.suspend(fa)))(outcome => F.delay(done(outcome)))

      F.void(F.startDetached(F.guaranteeCase(reported) {
        case ExitCase.Canceled => F.delay(done(Left(CancellationException("the shared request was cancelled"))))
        case _                 => F.unit
      }))
    catch
      case error: Throwable =>
        done(Left(error))
        throw error

  given blocking: Effect[Try] = new Effect[Try]:
    def pure[A](a: A): Try[A]                                          = Success(a)
    def delay[A](a: => A): Try[A]                                      = Try(a)
    def map[A, B](fa: Try[A])(f: A => B): Try[B]                       = fa.map(f)
    def flatMap[A, B](fa: Try[A])(f: A => Try[B]): Try[B]              = fa.flatMap(f)
    def raiseError[A](error: Throwable): Try[A]                        = Failure(error)
    def handleErrorWith[A](fa: Try[A])(f: Throwable => Try[A]): Try[A] = fa.recoverWith { case error => f(error) }
    def sleep(duration: FiniteDuration): Try[Unit]                     = Try(Thread.sleep(duration.toMillis))
    def race[A, B](first: Try[A], second: Try[B]): Try[Either[A, B]]   = first.map(Left(_))
    def uncancelable[A](fa: Try[A]): Try[A]                            = fa
    def interruptible[A](body: => A): Try[A]                           = Try(body)

    def start[A](fa: Try[A]): Try[Fiber[Try, A]] =
      Success(
        new Fiber[Try, A]:
          def join: Try[A]      = fa
          def cancel: Try[Unit] = unit
      )

    def fromCompletableFuture[A](future: => CompletableFuture[A]): Try[A] =
      Try {
        try future.get()
        catch case error: ExecutionException if error.getCause != null => throw error.getCause
      }

    def guaranteeCase[A](fa: Try[A])(finalizer: ExitCase => Try[Unit]): Try[A] =
      fa.transform(a => finalizer(ExitCase.Succeeded).map(_ => a), error => runFinalizer(ExitCase.Errored(error), finalizer).flatMap(_ => fa))

    def bracketCase[A, B](acquire: Try[A])(use: A => Try[B])(release: (A, ExitCase) => Try[Unit]): Try[B] =
      acquire.flatMap(a => guaranteeCase(suspend(use(a)))(exitCase => release(a, exitCase)))

    def tailRecM[A, B](initial: A)(f: A => Try[Either[A, B]]): Try[B] =
      @tailrec
      def loop(state: A): Try[B] =
        suspend(f(state)) match
          case Success(Left(next))   => loop(next)
          case Success(Right(value)) => Success(value)
          case Failure(error)        => Failure(error)
      loop(initial)

    override def suspend[A](fa: => Try[A]): Try[A] = Try(fa).flatten

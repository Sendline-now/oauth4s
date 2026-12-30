package oauth4s.runtime.ox

import ox.{forkCancellable, sleep, supervised}

import oauth4s.testkit.RuntimeSuite

import scala.concurrent.duration.given
import oauth4s.runtime.ox.OxInstances.given

final class OxRuntimeSpec extends RuntimeSuite[Direct]("ox Direct"):
  protected def unsafeRun[A](fa: Direct[A]): A  = supervised(fa)
  protected def abandon[A](fa: Direct[A]): Unit =
    supervised {
      val fork = forkCancellable(fa)
      sleep(100.millis)
      val _    = fork.cancel()
    }

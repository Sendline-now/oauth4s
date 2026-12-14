package oauth4s.runtime.rapid

import rapid.Task

import oauth4s.testkit.RuntimeSuite

import scala.concurrent.duration.given
import oauth4s.runtime.rapid.RapidInstances.given

final class RapidRuntimeSpec extends RuntimeSuite[Task]("rapid Task"):
  protected def unsafeRun[A](fa: Task[A]): A  = fa.sync()
  protected def abandon[A](fa: Task[A]): Unit = fa.start.flatMap(fiber => Task.sleep(100.millis).flatMap(_ => fiber.cancel)).unit.sync()

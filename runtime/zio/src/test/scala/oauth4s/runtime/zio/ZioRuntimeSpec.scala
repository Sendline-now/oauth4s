package oauth4s.runtime.zio

import zio.{Duration, Runtime, Task, Unsafe, ZIO}

import oauth4s.testkit.RuntimeSuite

import oauth4s.runtime.zio.ZioInstances.given

final class ZioRuntimeSpec extends RuntimeSuite[Task]("zio Task"):
  protected def unsafeRun[A](fa: Task[A]): A  = Unsafe.unsafe(unsafe ?=> Runtime.default.unsafe.run(fa).getOrThrow())
  protected def abandon[A](fa: Task[A]): Unit = unsafeRun(fa.fork.flatMap(fiber => ZIO.sleep(Duration.fromMillis(100)) *> fiber.interrupt.unit))

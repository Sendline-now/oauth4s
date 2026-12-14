package oauth4s.http.http4s

import cats.effect.IO

import org.http4s.ember.client.EmberClientBuilder

import oauth4s.http.HttpClient
import oauth4s.testkit.HttpClientSuite

import scala.concurrent.duration.given
import cats.effect.unsafe.implicits.global
import oauth4s.runtime.cats.CatsInstances.given

final class Http4sHttpClientSuiteSpec extends HttpClientSuite[IO]("http4s"):
  private val (ember, release) = EmberClientBuilder.default[IO].build.allocated.unsafeRunSync()

  protected val client: HttpClient[IO]            = Http4sHttpClient(ember)
  protected def impatient: Option[HttpClient[IO]] = Some(Http4sHttpClient(ember, timeout = 1.second))
  protected def unsafeRun[A](fa: IO[A]): A        = fa.unsafeRunSync()

  override protected def afterAll(): Unit =
    super.afterAll()
    release.unsafeRunSync()

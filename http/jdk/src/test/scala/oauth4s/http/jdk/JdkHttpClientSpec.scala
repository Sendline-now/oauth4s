package oauth4s.http.jdk

import java.net.http.HttpClient as JavaHttpClient

import scala.util.Try

import oauth4s.http.HttpClient
import oauth4s.testkit.HttpClientSuite

import oauth4s.Effect.given
import scala.concurrent.duration.given

final class JdkHttpClientSpec extends HttpClientSuite[Try]("java.net.http"):
  protected val client: HttpClient[Try]            = JdkHttpClient[Try]()
  protected def impatient: Option[HttpClient[Try]] = Some(JdkHttpClient[Try](timeout = 1.second))
  protected def unsafeRun[A](fa: Try[A]): A        = fa.get

  "a client of java.net.http that was told to follow redirects" should {
    "be refused when it is handed over, before it can send a secret anywhere" in {
      val following = JavaHttpClient.newBuilder().followRedirects(JavaHttpClient.Redirect.NORMAL).build()

      intercept[IllegalArgumentException](JdkHttpClient.from[Try](following)).getMessage should include("Redirect.NEVER")
    }
  }

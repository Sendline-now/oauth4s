package oauth4s

import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.{CompletableFuture, CountDownLatch}

import scala.util.Try

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import oauth4s.json.JsonCodec
import oauth4s.http.HttpResponse
import oauth4s.OAuthClientSpec.{clientOf, errorOf}

import scala.concurrent.duration.given

final class TokenSourceSpec extends AnyWordSpec, Matchers:
  import TokenSourceSpec.*

  "a client credentials token source" should {
    "ask once, serve the token until it is about to expire, and ask again after that or when told the token was refused" in {
      val time          = ManualTime()
      val http          = RecordingHttp.sequence(token("access-1"), token("access-2"), token("access-3"))
      given Effect[Try] = time
      val source        = TokenSource.clientCredentials(clientOf(http, time = time), Scope.of("read"), leeway = 1.minute)

      val first    = List.fill(3)(source.accessToken.get.value)
      time.advance(58.minutes)
      val early    = source.accessToken.get.value
      time.advance(90.seconds)
      val renewed  = source.accessToken.get.value
      source.invalidate(AccessToken("access-1")).get
      val unmoved  = source.accessToken.get.value
      source.invalidate(AccessToken("access-2")).get
      val replaced = source.accessToken.get.value

      (first, early, renewed, unmoved, replaced, http.requests.size) shouldBe (
        List("access-1", "access-1", "access-1"),
        "access-1",
        "access-2",
        "access-2",
        "access-3",
        3,
      )
    }
  }

  "a refreshing token source" should {
    "serve the initial token, refresh with its refresh token, and keep that token when the server does not rotate it" in {
      val time          = ManualTime()
      val http          = RecordingHttp.sequence(token("access-1", Some("refresh-1")), token("access-2"), token("access-3", Some("refresh-3")), token("access-4"))
      given Effect[Try] = time
      val client        = clientOf(http, time = time)
      val source        = TokenSource.refreshing(client, client.clientCredentials().get)

      val initial = source.accessToken.get.value
      time.advance(1.hour)
      val second  = (source.accessToken.get.value, http.lastForm.get("refresh_token"))
      time.advance(1.hour)
      val third   = (source.accessToken.get.value, http.lastForm.get("refresh_token"))
      time.advance(1.hour)
      val fourth  = (source.accessToken.get.value, http.lastForm.get("refresh_token"))

      (initial, second, third, fourth) shouldBe (
        "access-1",
        ("access-2", Some("refresh-1")),
        ("access-3", Some("refresh-1")),
        ("access-4", Some("refresh-3")),
      )
    }

    "fail once the token has expired when there was never a refresh token to renew it with" in {
      val time          = ManualTime()
      val http          = RecordingHttp.sequence(token("access-1"))
      given Effect[Try] = time
      val client        = clientOf(http, time = time)
      val source        = TokenSource.refreshing(client, client.clientCredentials().get)

      time.advance(2.hours)

      errorOf(source.accessToken) shouldBe OAuthError.TokenExpired
    }
  }

  "any token source" should {
    "keep serving a token that cannot be renewed until it really runs out, and cache one that lives for less than the leeway" in {
      val time          = ManualTime()
      val short         = HttpResponse.json("""{"access_token":"short","expires_in":50}""")
      val http          = RecordingHttp.sequence(short, short, short)
      given Effect[Try] = time
      val client        = clientOf(http, time = time)
      val fixed         = TokenSource.refreshing(client, client.clientCredentials().get)
      val renewable     = TokenSource.clientCredentials(client)

      renewable.accessToken.get
      time.advance(39.seconds)
      val cached = (renewable.accessToken.get.value, http.requests.size)
      time.advance(10.seconds)
      val last   = fixed.accessToken.get.value
      time.advance(1.second)

      (cached, last, errorOf(fixed.accessToken)) shouldBe (("short", 2), "short", OAuthError.TokenExpired)
    }

    "serve the token it still holds when renewing it early fails, and report the failure once the token has run out" in {
      val time          = ManualTime()
      val http          = RecordingHttp.sequence(token("access-1"), Fixtures.rejected("server_error", status = 500), Fixtures.rejected("server_error", status = 500))
      given Effect[Try] = time
      val source        = TokenSource.clientCredentials(clientOf(http, time = time))

      source.accessToken.get
      time.advance(3570.seconds)
      val early = source.accessToken.get.value
      time.advance(30.seconds)

      (early, errorOf(source.accessToken), http.requests.size) shouldBe ("access-1", OAuthError.Rejected(ErrorCode.ServerError, Some(""), None), 3)
    }

    "save every renewed token, with the refresh token that renews it next, before anyone receives it" in {
      val time          = ManualTime()
      val saved         = AtomicReference(Vector.empty[(String, Option[String])])
      val http          = RecordingHttp.sequence(token("access-1", Some("refresh-1")), token("access-2", Some("refresh-2")), token("access-3"))
      given Effect[Try] = time
      val client        = clientOf(http, time = time)
      val source        = TokenSource.persisted(client, client.clientCredentials().get) { renewed =>
        Try(saved.updateAndGet(_ :+ (renewed.accessToken.value, renewed.refreshToken.map(_.value))): Unit)
      }

      source.accessToken.get
      time.advance(1.hour)
      source.accessToken.get
      time.advance(1.hour)
      source.accessToken.get

      saved.get shouldBe Vector(("access-2", Some("refresh-2")), ("access-3", Some("refresh-2")))
    }

    "hold a renewed token back while it cannot be saved, and save it on the next call without asking the server again" in {
      val time          = ManualTime()
      val broken        = AtomicReference(true)
      val saved         = AtomicReference(Vector.empty[String])
      val http          = RecordingHttp.sequence(token("access-1", Some("refresh-1")), token("access-2", Some("refresh-2")))
      given Effect[Try] = time
      val client        = clientOf(http, time = time)
      val source        = TokenSource.persisted(client, client.clientCredentials().get) { renewed =>
        if broken.get
        then Try(throw IllegalStateException("the store is down"))
        else Try(saved.updateAndGet(_ :+ renewed.accessToken.value): Unit)
      }

      time.advance(2.hours)
      val failures = List.fill(2)(source.accessToken.failed.get.getMessage)
      broken.set(false)
      val served   = List.fill(2)(source.accessToken.get.value)

      (failures, served, saved.get, http.requests.size) shouldBe (
        List("the store is down", "the store is down"),
        List("access-2", "access-2"),
        Vector("access-2"),
        2,
      )
    }

    "send one request for callers that arrive together, and give each of them its result" in {
      val start  = CountDownLatch(1)
      val http   = RecordingHttp { _ =>
        Thread.sleep(200)
        token("access-1")
      }
      val source = TokenSource.clientCredentials(OAuthClient[Try](Fixtures.Config)(using Effect.blocking, http, JsonCodec.native))(using Effect.blocking)
      val calls  = List.fill(8)(CompletableFuture.supplyAsync { () =>
        start.await()
        source.accessToken.get.value
      })

      start.countDown()

      (calls.map(_.get), http.requests.size) shouldBe (List.fill(8)("access-1"), 1)
    }
  }

object TokenSourceSpec:

  def token(access: String, refresh: Option[String] = None): HttpResponse =
    HttpResponse.json(s"""{"access_token":"$access","expires_in":3600${refresh.fold("")(value => s""","refresh_token":"$value"""")}}""")

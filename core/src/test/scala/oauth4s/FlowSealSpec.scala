package oauth4s

import scala.util.Try

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import oauth4s.OAuthClientSpec.errorOf

import oauth4s.Effect.given
import scala.concurrent.duration.given

final class FlowSealSpec extends AnyWordSpec, Matchers:
  private val time = ManualTime()
  private val flow = OAuthClientSpec.clientOf(RecordingHttp.routes()).authorize(Fixtures.Redirect).get.withAttribute("returnTo", "/settings")
  private val seal = FlowSeal(FlowSeal.generateKey[Try].get)

  "a sealed flow" should {
    "open to the flow it was made of, fit a cookie, and show nothing of what is inside" in {
      val text = seal.seal[Try](flow)(using time).get

      (
        seal.open[Try](text)(using time).get,
        text.length < 2048,
        text.forall(char => char.isLetterOrDigit || char == '-' || char == '_'),
        text.contains(flow.state.value),
        seal.seal[Try](flow)(using time).get == text,
      ) shouldBe (flow, true, true, false, false)
    }

    "not open with another key, after a change, or from text that never was a seal" in {
      val text    = seal.seal[Try](flow)(using time).get
      val changed = text.updated(text.length / 2, if text(text.length / 2) == 'A' then 'B' else 'A')
      val other   = FlowSeal(FlowSeal.generateKey[Try].get)
      val foreign = OAuthError.InvalidFlow("it was not sealed with this key, or it was changed since")

      (
        errorOf(other.open[Try](text)(using time)),
        errorOf(seal.open[Try](changed)(using time)),
        List("", "AQ", "not base64!", "AAAA").map(junk => errorOf(seal.open[Try](junk)(using time))).distinct,
      ) shouldBe (foreign, foreign, List(foreign))
    }

    "not open once its lifetime is over" in {
      val clock = ManualTime()
      val short = seal.withLifetime(1.minute)
      val text  = short.seal[Try](flow)(using clock).get

      clock.advance(59.seconds)
      val inTime = short.open[Try](text)(using clock).isSuccess
      clock.advance(1.second)

      (inTime, errorOf(short.open[Try](text)(using clock))) shouldBe (true, OAuthError.InvalidFlow("it was started too long ago"))
    }

    "need a key of 32 bytes" in {
      (FlowSeal.parse("c2hvcnQ").isDefined, FlowSeal.parse("not base64!").isDefined, Try(FlowSeal("c2hvcnQ")).isFailure) shouldBe (false, false, true)
    }
  }

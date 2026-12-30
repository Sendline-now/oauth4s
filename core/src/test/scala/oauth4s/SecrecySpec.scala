package oauth4s

import java.io.IOException
import java.util.Base64

import scala.util.Try

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import oauth4s.json.Json
import oauth4s.internal.Requests
import oauth4s.http.{HttpHeaders, HttpRequest, HttpResponse}
import oauth4s.OAuthClientSpec.clientOf

import oauth4s.Effect.given
import scala.concurrent.duration.given

final class SecrecySpec extends AnyWordSpec, Matchers:
  import SecrecySpec.*

  "what the library prints" should {
    "never contain a secret, a token, a code, a state or a body, whatever value is printed" in {
      val printed = List[Any](
        ClientSecret(Marker),
        AccessToken(Marker),
        RefreshToken(Marker),
        IdToken(Marker),
        AuthorizationCode(Marker),
        DeviceCode(Marker),
        State(Marker),
        Nonce(Marker),
        CodeVerifier.parse(Marker),
        Some(AccessToken(Marker)),
        ClientAuthentication.SecretPost(ClientSecret(Marker)),
        Fixtures.Config.withTokenParameter("service_token", Marker),
        HttpRequest.get(s"https://api.example.com/me?access_token=$Marker", "Authorization" -> s"Bearer $Marker"),
        HttpRequest.post("https://auth.example.com/token", s"code=$Marker"),
        HttpResponse.json(s"""{"access_token":"$Marker"}""").copy(headers = HttpHeaders.of("Set-Cookie" -> Marker)),
        HttpHeaders.of("Authorization"                                                      -> Marker),
        AuthorizationFlow(s"https://auth.example.com/authorize?state=$Marker", State(Marker), Fixtures.Redirect).withAttribute("user", Marker),
        AuthorizationCallback.fromUrl(s"https://app.example.com/cb?code=$Marker&state=$Marker"),
        TokenResponse(AccessToken(Marker), ManualTime.Start).withRefreshToken(Some(RefreshToken(Marker))).withRaw(Json.str(Marker)),
        DeviceAuthorization(DeviceCode(Marker), UserCode(Marker), "https://auth.example.com/activate", 1.minute, ManualTime.Start),
        Introspection(active = true).withSubject(Some(Marker)).withUsername(Some(Marker)),
        FlowSeal(Base64.getUrlEncoder.withoutPadding.encodeToString(Marker.take(32).getBytes)),
      )

      printed.map(_.toString).filter(_.contains(Marker)) shouldBe Nil
    }

    "never repeat what a server, a callback or a transport wrote, unless the details are asked for" in {
      val errors = List(
        OAuthError.Rejected(ErrorCode.InvalidGrant, Some(s"token $Marker is malformed"), None),
        OAuthError.UnexpectedStatus(502, Marker),
        OAuthError.Transport(IOException(s"GET https://api.example.com?access_token=$Marker")),
        OAuthError.InvalidUrl(s"https://api.example.com/me?access_token=$Marker", "it must use https"),
        OAuthError.IssuerMismatch(Fixtures.Issuer, Some(s"https://evil.example.com?x=$Marker")),
      )

      (
        errors.flatMap(error => List(error.message, error.toString, error.toThrowable.getMessage)).filter(_.contains(Marker)),
        errors.take(3).map(_.details.contains(Marker)),
        OAuthError.Rejected(ErrorCode.parse("bad\ncode"), None, None).message,
      ) shouldBe (Nil, List(true, true, true), "the server answered bad code")
    }

    "leave out the message of a transport failure that repeats the query of the request, and keep any other cause as it is" in {
      val leaking  = IOException("request failed", IOException(s"GET https://api.example.com/me?access_token=$Marker timed out"))
      val harmless = IOException("connection refused")

      def failed(cause: Throwable): Throwable =
        Requests.get[Try]("https://api.example.com/me", List("access_token" -> Marker), HttpHeaders.empty)(using summon, RecordingHttp.failing(cause)).failed.get.getCause

      val redacted = failed(leaking)

      (failed(harmless), redacted.getMessage.contains(Marker), redacted.getMessage.take(19), Option(redacted.getCause)) shouldBe (
        harmless,
        false,
        "java.io.IOException",
        None
      )
    }

    "not be a server's error description either, when an exchange is refused" in {
      val http = RecordingHttp.sequence(Fixtures.rejected("invalid_grant", s"code $Marker was already used"))

      clientOf(http).clientCredentials().failed.map(_.getMessage).get shouldBe "the server answered invalid_grant"
    }
  }

object SecrecySpec:
  val Marker: String = "m4rk3r-m4rk3r-m4rk3r-m4rk3r-m4rk3r-m4rk3r-m4rk3r"

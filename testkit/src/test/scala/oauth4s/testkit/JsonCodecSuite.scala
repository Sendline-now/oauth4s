package oauth4s.testkit

import java.time.Instant

import scala.util.Try

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import oauth4s.{OAuthClient, TokenResponse}
import oauth4s.json.{Json, JsonCodec, JsonDecoder}

import oauth4s.Effect.given

abstract class JsonCodecSuite(library: String)(using codec: JsonCodec, decoder: JsonDecoder[JsonCodecSuite.User]) extends AnyWordSpec, Matchers:
  import JsonCodecSuite.*

  protected def roundTrip(token: TokenResponse): Either[String, TokenResponse]

  s"the $library codec" should {
    "parse a document into the same tree as the built-in one, and render it back" in {
      val expected = JsonCodec.native.parse(Document)

      (codec.parse(Document), codec.parse(Document).map(codec.render).flatMap(JsonCodec.native.parse)) shouldBe (expected, expected)
    }

    "refuse what is not JSON" in {
      List("""{"a":1,}""", "[1,2", "", """{"a":"b"} trailing""").map(codec.parse(_).isLeft) shouldBe List(true, true, true, true)
    }

    "not repeat the document it could not read, since it may hold a token" in {
      val broken = List("""{"access_token":"m4rk3r" "x":1}""", """{"access_token":"m4rk3r",}""", """m4rk3r""", """{"access_token":m4rk3r}""", """{"a":1} m4rk3r""")

      broken.flatMap(codec.parse(_).left.toOption).map(_.message).filter(_.contains("m4rk3r")) shouldBe Nil
    }

    "read the moments and the lifetimes of a token response alike" in {
      def read(json: String) = codec.parse(json).toOption.map(TokenResponse.fromJson(_, Instant.EPOCH).map(_.expiresIn.map(_.toMillis)).left.map(_.message))

      List("""{"access_token":"a","expires_in":1.5}""", """{"access_token":"a","expires_in":"60"}""", """{"access_token":"a","expires_in":1e30}""").map(
        read
      ) shouldBe List(
        Some(Right(Some(1500L))),
        Some(Right(Some(60000L))),
        Some(Left("the response is malformed: 'expires_in' is not a non-negative number of seconds")),
      )
    }

    "be the parser an OAuth client reads its token response with" in {
      val http  = StubHttpClient.routes[Try](RuntimeSuite.Token.value -> RuntimeSuite.TokenReply)
      val token = OAuthClient[Try](RuntimeSuite.Config)(using summon, http, codec).clientCredentials().get

      (token.accessToken.value, token.scope.map(_.render), token.raw.string("refresh_token")) shouldBe ("access-1", Some("read write"), Some("refresh-1"))
    }
  }

  s"a $library decoder" should {
    "decode a type of the application from the tree, and report what does not fit" in {
      (Json.obj("id" -> Json.num(7), "name" -> Json.str("Ann")).as[User], Json.obj("id" -> Json.str("seven")).as[User].isLeft) shouldBe (Right(User(7, "Ann")), true)
    }

    "encode and decode a token response with the library's own codecs" in {
      val token = TokenResponse.fromJson(JsonCodec.native.parse(RuntimeSuite.TokenReply.body).toOption.get, Instant.parse("2026-01-01T00:00:00Z")).toOption.get

      roundTrip(token).map(_.withRaw(Json.Null)) shouldBe Right(token.withRaw(Json.Null))
    }

    "say what is wrong with a value without repeating the value" in {
      val wrong = Json.obj("id" -> Json.str("m4rk3r"), "name" -> Json.num(7)).as[User]

      (wrong.isLeft, wrong.left.map(_.message.contains("m4rk3r"))) shouldBe (true, Left(false))
    }
  }

object JsonCodecSuite:
  final case class User(id: Long, name: String)

  val Document: String = """{"a":1,"b":[true,null,"text",-2.5],"c":{"d":{}},"e":false,"f":"é\n\"","g":[]}"""

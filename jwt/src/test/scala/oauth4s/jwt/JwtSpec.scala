package oauth4s.jwt

import java.util.Base64
import java.time.Instant
import javax.crypto.spec.SecretKeySpec
import java.security.spec.ECGenParameterSpec
import java.security.{Key, KeyPair, KeyPairGenerator}
import java.security.interfaces.{ECPublicKey, RSAPublicKey}
import java.util.concurrent.{CompletableFuture, CountDownLatch}

import scala.util.Try

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import oauth4s.json.{Json, JsonCodec}
import oauth4s.http.HttpResponse
import oauth4s.internal.Base64Url
import oauth4s.{Effect, Endpoint, ManualTime, RecordingHttp}

import scala.concurrent.duration.given

final class JwtSpec extends AnyWordSpec, Matchers:
  import JwtSpec.*

  "a signed token" should {
    "verify with the key it was signed with, for every asymmetric family and for HMAC when it is allowed" in {
      val results = List[(JwsAlgorithm, (Key, Jwk))](
        JwsAlgorithm.RS256 -> (Rsa.getPrivate, rsaJwk(Rsa, "k1")),
        JwsAlgorithm.PS384 -> (Rsa.getPrivate, rsaJwk(Rsa, "k1")),
        JwsAlgorithm.ES256 -> (Ec.getPrivate, ecJwk(Ec, "k1")),
        JwsAlgorithm.HS512 -> (Secret, Jwk.symmetric(Secret.getEncoded, Some("k1"))),
      ).map { case (algorithm, (signingKey, jwk)) =>
        val token = JwtSigner.sign(claims(), algorithm, signingKey, Some("k1")).toOption.get

        JwtVerifier.verify(token, Jwks.of(jwk), Validation.withAlgorithms(algorithm), Now).map(_.claims.subject)
      }

      results shouldBe List.fill(4)(Right(Some("user-1")))
    }

    "verify when another implementation signed it, with each of the twelve algorithms and with no other of them" in {
      val keys    = Jwks.parse(SignatureVectors.Keys).toOption.get
      val results = SignatureVectors.Tokens.map { (algorithm, token) =>
        val others = JwsAlgorithm.values.filterNot(_ == algorithm).toList

        (
          JwtVerifier.verify(token, keys, Validation.withAlgorithms(algorithm), Now).map(_.claims.subject),
          JwtVerifier.verify(token, keys, Validation.withAlgorithms(others.head, others.tail*), Now),
          JwtVerifier.verify(tampered(token), keys, Validation.withAlgorithms(algorithm), Now),
        )
      }

      (SignatureVectors.Tokens.map(_._1).toSet, results) shouldBe (
        JwsAlgorithm.values.toSet,
        SignatureVectors.Tokens.map((algorithm, _) => (Right(Some("user-1")), Left(JwtError.AlgorithmNotAllowed(algorithm)), Left(JwtError.InvalidSignature))),
      )
    }

    "be refused when its key is too weak, on another curve, meant for encryption only, or the key of another issuer" in {
      val weakJwk   = Jwk.fromJson(Json.parse(SignatureVectors.WeakKey).toOption.get).toOption.get
      val shortKey  = SecretKeySpec(Array.fill[Byte](16)(7), "HmacSHA256")
      val token     = signed(claims())
      val key       = rsaJwk(Rsa, "k1")
      val encrypts  = key.withOperations(Vector("encrypt"))
      val verifies  = key.withOperations(Vector("verify"))
      val templated = key.withIssuer(Some("https://issuer.example.com/{tenantid}"))
      val tenant    = signed(claims("iss" -> Json.str("https://issuer.example.com/t-1"), "tid" -> Json.str("t-1")))
      val anyIssuer = JwtValidation.default

      (
        JwtVerifier.verify(SignatureVectors.WeakToken, Jwks.of(weakJwk), Validation, Now),
        JwtSigner.sign(claims(), JwsAlgorithm.HS256, shortKey),
        JwtSigner.sign(claims(), JwsAlgorithm.ES384, Ec.getPrivate),
        JwtVerifier.verify(token, Jwks.of(encrypts), Validation, Now),
        JwtVerifier.verify(token, Jwks.of(verifies), Validation, Now).isRight,
        JwtVerifier.verify(tenant, Jwks.of(templated), anyIssuer, Now).isRight,
        JwtVerifier.verify(token, Jwks.of(templated), anyIssuer, Now),
      ) shouldBe (
        Left(JwtError.InvalidKey("an RSA key needs at least 2048 bits, this one has 1024")),
        Left(JwtError.InvalidKey("HS256 needs a secret of at least 32 bytes")),
        Left(JwtError.InvalidKey("ES384 needs a key on P-384")),
        Left(JwtError.UnknownKey(Some("k1"))),
        true,
        true,
        Left(JwtError.InvalidKey("it signs for another issuer")),
      )
    }

    "be refused when a claim it is judged by has a type that cannot be judged" in {
      val keys = Jwks.of(rsaJwk(Rsa, "k1"))

      def judged(claim: (String, Json)) = JwtVerifier.verify(signed(claims(claim)), keys, Validation, Now).left.map(_.message).map(_ => "accepted").merge

      List(
        "exp" -> Json.str("soon"),
        "exp" -> Json.num(Long.MaxValue),
        "nbf" -> Json.bool(true),
        "iat" -> Json.str("yesterday"),
        "aud" -> Json.arr(Json.str("client-1"), Json.num(7)),
        "iss" -> Json.arr(Json.str("https://issuer.example.com")),
      ).map(judged) shouldBe List(
        "the claim 'exp' is invalid: it is not a point in time",
        "the claim 'exp' is invalid: it is not a point in time",
        "the claim 'nbf' is invalid: it is not a point in time",
        "the claim 'iat' is invalid: it is not a point in time",
        "the claim 'aud' is invalid: it is neither a string nor a list of strings",
        "the token comes from no issuer, not from 'https://issuer.example.com'",
      )
    }

    "pass for an access token only when it has the type and the claims of RFC 9068" in {
      val keys   = Jwks.of(rsaJwk(Rsa, "k1"))
      val full   = claims("aud" -> Json.str("api"), "client_id" -> Json.str("client-1"), "iat" -> Json.num(Now.getEpochSecond), "jti" -> Json.str("t-1"))
      val policy = JwtValidation.accessToken("https://issuer.example.com", "api")

      def typed(payload: Json, tokenType: String) = JwtSigner.sign(payload, JwsAlgorithm.RS256, Rsa.getPrivate, Some("k1"), tokenType).toOption.get

      (
        JwtVerifier.verify(typed(full, "at+jwt"), keys, policy, Now).isRight,
        JwtVerifier.verify(typed(full, "application/at+JWT"), keys, policy, Now).isRight,
        JwtVerifier.verify(typed(full, "JWT"), keys, policy, Now),
        JwtVerifier.verify(typed(claims("aud" -> Json.str("api")), "at+jwt"), keys, policy, Now),
      ) shouldBe (
        true,
        true,
        Left(JwtError.UnexpectedType(Set("at+jwt"), Some("JWT"))),
        Left(JwtError.MissingClaim("client_id")),
      )
    }

    "print neither its claims nor its signature, verified or not" in {
      val token    = signed(claims("email" -> Json.str("ann@example.com")))
      val verified = JwtVerifier.verify(token, Jwks.of(rsaJwk(Rsa, "k1")), Validation, Now).toOption.get
      val printed  = List(verified.toString, verified.claims.toString, UnverifiedJwt.parse(token).toString)

      (printed.filter(text => text.contains("ann@") || text.contains("user-1") || text.contains(token.takeRight(20))), verified.claims.toString) shouldBe (
        Nil,
        "JwtClaims(iss, sub, aud, exp, email)",
      )
    }

    "be refused when a byte of it changed, when it names no algorithm, or when its key signs for another family" in {
      val token    = JwtSigner.sign(claims(), JwsAlgorithm.RS256, Rsa.getPrivate, Some("k1")).toOption.get
      val keys     = Jwks.of(rsaJwk(Rsa, "k1"))
      val forged   = token.split('.').toList match
        case header :: _ :: signature :: Nil => s"$header.${Base64Url.encode("""{"sub":"admin","exp":9999999999}""")}.$signature"
        case _                               => token
      val unsigned = s"${Base64Url.encode("""{"alg":"none"}""")}.${Base64Url.encode("""{"sub":"admin"}""")}."
      val confused = JwtSigner.sign(claims(), JwsAlgorithm.HS256, SecretKeySpec(Rsa.getPublic.getEncoded, "HmacSHA256"), Some("k1")).toOption.get

      (
        JwtVerifier.verify(forged, keys, Validation, Now),
        JwtVerifier.verify(unsigned, keys, Validation, Now),
        JwtVerifier.verify(confused, keys, Validation, Now),
        JwtVerifier.verify(confused, keys, Validation.withAlgorithms(JwsAlgorithm.HS256), Now),
        JwtVerifier.verify("not.a.token", keys, Validation, Now).left.map(_.message.take(23)),
      ) shouldBe (
        Left(JwtError.InvalidSignature),
        Left(JwtError.UnsupportedAlgorithm("none")),
        Left(JwtError.AlgorithmNotAllowed(JwsAlgorithm.HS256)),
        Left(JwtError.UnknownKey(Some("k1"))),
        Left("the token is malformed:"),
      )
    }

    "be refused outside its lifetime, allowing for the leeway, and without an expiry unless that is waived" in {
      val keys    = Jwks.of(rsaJwk(Rsa, "k1"))
      val expired = signed(claims("exp" -> Json.num(Now.getEpochSecond - 120)))
      val recent  = signed(claims("exp" -> Json.num(Now.getEpochSecond - 30)))
      val future  = signed(claims("nbf" -> Json.num(Now.getEpochSecond + 300)))
      val endless = signed(Json.obj("sub" -> Json.str("user-1"), "iss" -> Json.str("https://issuer.example.com"), "aud" -> Json.str("client-1")))

      (
        JwtVerifier.verify(expired, keys, Validation, Now),
        JwtVerifier.verify(recent, keys, Validation, Now).isRight,
        JwtVerifier.verify(recent, keys, Validation.withLeeway(0.seconds), Now).isLeft,
        JwtVerifier.verify(future, keys, Validation, Now),
        JwtVerifier.verify(endless, keys, Validation, Now),
        JwtVerifier.verify(endless, keys, Validation.withoutExpiry, Now).isRight,
      ) shouldBe (
        Left(JwtError.Expired(Now.minusSeconds(120))),
        true,
        true,
        Left(JwtError.NotYetValid(Now.plusSeconds(300))),
        Left(JwtError.MissingClaim("exp")),
        true,
      )
    }

    "be refused from another issuer, for another audience, with another nonce or by a check of the caller's own" in {
      val keys  = Jwks.of(rsaJwk(Rsa, "k1"))
      val token = signed(claims("aud" -> Json.strings(List("client-1", "client-2")), "nonce" -> Json.str("n-1")))

      (
        JwtVerifier.verify(token, keys, Validation.withIssuer("https://other.example.com"), Now),
        JwtVerifier.verify(token, keys, Validation.withAudience("client-3"), Now),
        JwtVerifier.verify(token, keys, Validation.withNonce("n-2"), Now),
        JwtVerifier.verify(token, keys, Validation.withNonce("n-1"), Now).map(_.claims.audience),
        JwtVerifier.verify(token, keys, Validation.withCheck(_ => Left(JwtError.InvalidClaim("tid", "wrong tenant"))), Now),
      ) shouldBe (
        Left(JwtError.IssuerMismatch(Set("https://other.example.com"), Some("https://issuer.example.com"))),
        Left(JwtError.AudienceMismatch("client-3", Vector("client-1", "client-2"))),
        Left(JwtError.NonceMismatch),
        Right(Vector("client-1", "client-2")),
        Left(JwtError.InvalidClaim("tid", "wrong tenant")),
      )
    }

    "be refused when it requires an extension, and tried against every fitting key when it names none" in {
      val keys      = Jwks.of(rsaJwk(OtherRsa, "k0"), rsaJwk(Rsa, "k1"), ecJwk(Ec, "k2"))
      val header    = Base64Url.encode("""{"alg":"RS256","crit":["b64"],"b64":false}""")
      val critical  = s"$header.${Base64Url.encode("""{"sub":"user-1"}""")}.AAAA"
      val odd       = s"${Base64Url.encode("""{"alg":"RS256","crit":7}""")}.${Base64Url.encode("""{"sub":"user-1"}""")}.AAAA"
      val anonymous = JwtSigner.sign(claims(), JwsAlgorithm.RS256, Rsa.getPrivate).toOption.get

      (
        JwtVerifier.verify(critical, keys, Validation, Now),
        JwtVerifier.verify(odd, keys, Validation, Now),
        JwtVerifier.verify(anonymous, keys, Validation, Now).isRight,
      ) shouldBe (
        Left(JwtError.UnsupportedCritical(Vector("b64"))),
        Left(JwtError.UnsupportedCritical(Vector.empty)),
        true,
      )
    }
  }

  "a key set" should {
    "skip the keys it cannot use instead of failing as a whole" in {
      val text = s"""{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AAAA","kid":"ed"},{"kty":"RSA","kid":"broken"},${render(rsaJwkJson(Rsa, "k1"))}]}"""

      Jwks.parse(text).map(_.keys.map(key => (key.keyId, key.key.toString))) shouldBe Right(
        Vector((Some("ed"), "Unsupported(OKP)"), (Some("k1"), "Rsa(2048 bits)"))
      )
    }

    "be fetched once, served from memory, and fetched again for an unknown key id, but not more often than the cooldown" in {
      val time            = ManualTime(Now)
      val rotated         = s"""{"keys":[${render(rsaJwkJson(OtherRsa, "k2"))}]}"""
      val http            = RecordingHttp.sequence(HttpResponse.json(s"""{"keys":[${render(rsaJwkJson(Rsa, "k1"))}]}"""), HttpResponse.json(rotated), HttpResponse.json(rotated))
      given Effect[Try]   = time
      given RecordingHttp = http
      val source          = JwksSource.remote[Try](Endpoint("https://issuer.example.com/jwks"), lifetime = 1.hour, cooldown = 1.minute)
      val old             = signed(claims())
      val fresh           = JwtSigner.sign(claims(), JwsAlgorithm.RS256, OtherRsa.getPrivate, Some("k2")).toOption.get

      val first      = (JwtVerifier.verify[Try](old, source, Validation).isSuccess, JwtVerifier.verify[Try](old, source, Validation).isSuccess, http.requests.size)
      val unknown    = (JwtVerifier.verify[Try](fresh, source, Validation).failed.map(_.getMessage).get, http.requests.size)
      time.advance(2.minutes)
      val afterwards = (JwtVerifier.verify[Try](fresh, source, Validation).isSuccess, http.requests.size)

      (first, unknown, afterwards) shouldBe (
        (true, true, 1),
        ("no key in the set matches key id 'k2'", 1),
        (true, 2),
      )
    }
  }

  "a remote key set" should {
    "be asked for once by readers that arrive together" in {
      val start = CountDownLatch(1)
      val http  = RecordingHttp { _ =>
        Thread.sleep(200)
        HttpResponse.json(s"""{"keys":[${render(rsaJwkJson(Rsa, "k1"))}]}""")
      }
      val keys  = JwksSource.remote[Try](Endpoint("https://issuer.example.com/jwks"))(using Effect.blocking, http, JsonCodec.native)
      val reads = List.fill(8)(CompletableFuture.supplyAsync { () =>
        start.await()
        keys.keys.get.keys.size
      })

      start.countDown()

      (reads.map(_.get), http.requests.size) shouldBe (List.fill(8)(1), 1)
    }

    "leave a server that fails alone for a few seconds, then ask it again" in {
      val time   = ManualTime(Now)
      val broken = HttpResponse.of(503, "")
      val http   = RecordingHttp.sequence(broken, HttpResponse.json(s"""{"keys":[${render(rsaJwkJson(Rsa, "k1"))}]}"""))
      val source = JwksSource.remote[Try](Endpoint("https://issuer.example.com/jwks"))(using time, http, JsonCodec.native)
      val failed = List.fill(3)(source.keys.failed.map(_.getMessage).get).distinct
      val asked  = http.requests.size

      time.advance(5.seconds)

      (failed, asked, source.keys.map(_.keys.size).get, http.requests.size) shouldBe (List("the server answered HTTP 503"), 1, 1, 2)
    }
  }

  "a private key" should {
    "be read from a PKCS#8 PEM, and say what is wrong with one that is not" in {
      val pem = s"-----BEGIN PRIVATE KEY-----\n${Base64.getMimeEncoder.encodeToString(Ec.getPrivate.getEncoded)}\n-----END PRIVATE KEY-----"

      (
        JwtSigner.privateKey(pem, "EC").map(_.getAlgorithm),
        JwtSigner.privateKey(pem, "RSA").left.map(_.message.take(40)),
        JwtSigner.privateKey("-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----", "EC"),
      ) shouldBe (
        Right("EC"),
        Left("the key cannot be used: it is not a PKCS"),
        Left(JwtError.InvalidKey("the PEM body is not base64")),
      )
    }
  }

object JwtSpec:
  val Now: Instant = Instant.parse("2026-01-01T00:00:00Z")

  val Rsa: KeyPair          = rsaPair()
  val OtherRsa: KeyPair     = rsaPair()
  val Ec: KeyPair           = ecPair()
  val Secret: SecretKeySpec = SecretKeySpec(Array.fill[Byte](64)(7), "HmacSHA512")

  val Validation: JwtValidation = JwtValidation.of("https://issuer.example.com", "client-1")

  def claims(extra: (String, Json)*): Json =
    val standard = Vector(
      "iss" -> Json.str("https://issuer.example.com"),
      "sub" -> Json.str("user-1"),
      "aud" -> Json.str("client-1"),
      "exp" -> Json.num(Now.getEpochSecond + 300),
    )

    Json.Obj(standard.filterNot((name, _) => extra.exists(_._1 == name)) ++ extra)

  def signed(payload: Json): String = JwtSigner.sign(payload, JwsAlgorithm.RS256, Rsa.getPrivate, Some("k1")).toOption.get

  def render(json: Json): String = json.render

  def tampered(token: String): String =
    val (signed, signature) = token.splitAt(token.lastIndexOf('.') + 1)
    val first               = if signature.head == 'A' then 'B' else 'A'

    s"$signed$first${signature.tail}"

  def rsaJwkJson(pair: KeyPair, keyId: String): Json =
    val public = pair.getPublic.asInstanceOf[RSAPublicKey]

    Json.obj(
      "kty" -> Json.str("RSA"),
      "kid" -> Json.str(keyId),
      "use" -> Json.str("sig"),
      "n"   -> Json.str(Base64Url.encode(public.getModulus.toByteArray.dropWhile(_ == 0))),
      "e"   -> Json.str(Base64Url.encode(public.getPublicExponent.toByteArray.dropWhile(_ == 0))),
    )

  def rsaJwk(pair: KeyPair, keyId: String): Jwk = Jwk.fromJson(rsaJwkJson(pair, keyId)).toOption.get

  def ecJwk(pair: KeyPair, keyId: String): Jwk =
    val point = pair.getPublic.asInstanceOf[ECPublicKey].getW

    Jwk(JwkKey.Ec("P-256", BigInt(point.getAffineX), BigInt(point.getAffineY))).withKeyId(Some(keyId)).withUse(Some("sig"))

  private def rsaPair(): KeyPair =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair()

  private def ecPair(): KeyPair =
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(ECGenParameterSpec("secp256r1"))
    generator.generateKeyPair()

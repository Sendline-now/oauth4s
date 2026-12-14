package oauth4s.testkit

import java.time.Instant
import java.security.interfaces.RSAPublicKey
import java.security.{KeyPair, KeyPairGenerator}

import oauth4s.internal.Base64Url
import oauth4s.json.{Json, JsonCodec}
import oauth4s.{AccessToken, ClientId, IdToken, Issuer}
import oauth4s.jwt.{Jwk, Jwks, JwsAlgorithm, JwtSigner, JwtValidation}

final class TestIssuer private (val issuer: Issuer, val keyId: String, pair: KeyPair):
  val Lifetime: Long = 300

  def jwksJson: Json =
    val public = pair.getPublic.asInstanceOf[RSAPublicKey]

    Json.obj(
      "keys" -> Json.arr(
        Json.obj(
          "kty" -> Json.str("RSA"),
          "kid" -> Json.str(keyId),
          "use" -> Json.str("sig"),
          "alg" -> Json.str(JwsAlgorithm.RS256.name),
          "n"   -> Json.str(Base64Url.encode(unsigned(public.getModulus.toByteArray))),
          "e"   -> Json.str(Base64Url.encode(unsigned(public.getPublicExponent.toByteArray))),
        )
      )
    )

  def jwks: Jwks = Jwks.fromJson(jwksJson).fold(error => throw error.toThrowable, keys => keys)

  def key: Jwk = jwks.keys.head

  def sign(claims: Json, tokenType: String = "JWT")(using JsonCodec): String =
    JwtSigner.sign(claims, JwsAlgorithm.RS256, pair.getPrivate, Some(keyId), tokenType).fold(error => throw error.toThrowable, token => token)

  def idToken(audience: ClientId, subject: String, issuedAt: Instant, claims: (String, Json)*)(using JsonCodec): IdToken =
    IdToken(sign(claimed(audience.value, subject, issuedAt, claims)))

  def accessToken(audience: String, clientId: ClientId, subject: String, issuedAt: Instant, claims: (String, Json)*)(using JsonCodec): AccessToken =
    val own = Vector("client_id" -> Json.str(clientId.value), "jti" -> Json.str(s"$subject-${issuedAt.toEpochMilli}"))

    AccessToken(sign(claimed(audience, subject, issuedAt, own ++ claims), JwtValidation.AccessTokenType))
  end accessToken

  private def claimed(audience: String, subject: String, issuedAt: Instant, extra: Seq[(String, Json)]): Json =
    val standard = Vector(
      "iss" -> Json.str(issuer.value),
      "sub" -> Json.str(subject),
      "aud" -> Json.str(audience),
      "iat" -> Json.num(issuedAt.getEpochSecond),
      "exp" -> Json.num(issuedAt.getEpochSecond + Lifetime),
    )

    Json.Obj(standard.filterNot((name, _) => extra.exists(_._1 == name)) ++ extra.filterNot((_, value) => value == Json.Null))

  private def unsigned(bytes: Array[Byte]): Array[Byte] = bytes.dropWhile(_ == 0)

object TestIssuer:
  val DefaultIssuer: Issuer = Issuer("https://issuer.example.com")

  def apply(issuer: Issuer = DefaultIssuer, keyId: String = "test-key"): TestIssuer =
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)

    new TestIssuer(issuer, keyId, generator.generateKeyPair())

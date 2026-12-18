package oauth4s.benchmarks

import java.util.Base64
import java.time.Instant
import java.math.BigInteger
import java.security.spec.ECGenParameterSpec
import java.security.{KeyPair, KeyPairGenerator, PublicKey}
import java.security.interfaces.{ECPublicKey, RSAPublicKey}

import oauth4s.json.Json
import oauth4s.jwt.{JwsAlgorithm, JwtSigner}

final case class SigningKey(keyId: String, algorithm: JwsAlgorithm, pair: KeyPair):
  def publicKey: PublicKey = pair.getPublic

object Fixtures:
  val Issuer: String   = "https://auth.example.com/realms/shop"
  val Audience: String = "orders-api"
  val Subject: String  = "8f14e45f-ceea-467f-a8d5-2c4d6f0b2a91"
  val Lifetime: Long   = 24 * 60 * 60

  val keys: Vector[SigningKey] = Vector(rsa("rsa-1"), rsa("rsa-2"), ec("ec-1"), ec("ec-2"))

  val keySet: String = Json.obj("keys" -> Json.Arr(keys.map(jwk))).render

  val tokenResponse: String =
    Json
      .obj(
        "access_token"  -> Json.str(token("RS256")),
        "token_type"    -> Json.str("Bearer"),
        "expires_in"    -> Json.num(300L),
        "refresh_token" -> Json.str("8xLOxBtZp8GnFtG3pV5rCq0WcHk1sDmQyJzN4uE6aYw"),
        "scope"         -> Json.str("openid profile email orders:read orders:write"),
        "id_token"      -> Json.str(token("ES256")),
      )
      .render

  val discovery: String =
    s"""{
       |  "issuer": "$Issuer",
       |  "authorization_endpoint": "$Issuer/protocol/openid-connect/auth",
       |  "token_endpoint": "$Issuer/protocol/openid-connect/token",
       |  "device_authorization_endpoint": "$Issuer/protocol/openid-connect/auth/device",
       |  "introspection_endpoint": "$Issuer/protocol/openid-connect/token/introspect",
       |  "revocation_endpoint": "$Issuer/protocol/openid-connect/revoke",
       |  "userinfo_endpoint": "$Issuer/protocol/openid-connect/userinfo",
       |  "end_session_endpoint": "$Issuer/protocol/openid-connect/logout",
       |  "jwks_uri": "$Issuer/protocol/openid-connect/certs",
       |  "registration_endpoint": "$Issuer/clients-registrations/openid-connect",
       |  "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"],
       |  "response_types_supported": ["code", "id_token", "token", "id_token token", "code id_token", "code token", "code id_token token"],
       |  "response_modes_supported": ["query", "fragment", "form_post"],
       |  "subject_types_supported": ["public", "pairwise"],
       |  "id_token_signing_alg_values_supported": ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "ES512"],
       |  "userinfo_signing_alg_values_supported": ["RS256", "ES256"],
       |  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "client_secret_jwt", "tls_client_auth"],
       |  "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256", "PS256", "HS256"],
       |  "code_challenge_methods_supported": ["plain", "S256"],
       |  "scopes_supported": ["openid", "profile", "email", "address", "phone", "offline_access", "orders:read", "orders:write"],
       |  "claims_supported": ["aud", "sub", "iss", "auth_time", "name", "given_name", "family_name", "preferred_username", "email", "email_verified", "acr", "azp"],
       |  "claims_parameter_supported": true,
       |  "request_parameter_supported": true,
       |  "request_uri_parameter_supported": true,
       |  "require_request_uri_registration": true,
       |  "authorization_response_iss_parameter_supported": true,
       |  "backchannel_logout_supported": true,
       |  "backchannel_logout_session_supported": true,
       |  "frontchannel_logout_supported": true,
       |  "tls_client_certificate_bound_access_tokens": true
       |}""".stripMargin

  def token(algorithm: String): String = signed(algorithm, Vector(Audience, "reporting-api"), Issuer, Instant.now().minusSeconds(60))

  def forged(algorithm: String): String =
    val key = signing(algorithm)

    sign(SigningKey(key.keyId, key.algorithm, generate(key.algorithm)), claims(Vector(Audience), Issuer, Instant.now().minusSeconds(60)))

  def otherAudience(algorithm: String): String = signed(algorithm, Vector("billing-api"), Issuer, Instant.now().minusSeconds(60))

  def otherIssuer(algorithm: String): String = signed(algorithm, Vector(Audience), "https://auth.example.org/realms/shop", Instant.now().minusSeconds(60))

  def expired(algorithm: String): String = signed(algorithm, Vector(Audience), Issuer, Instant.now().minusSeconds(Lifetime + 3600))

  def signing(algorithm: String): SigningKey = keys.findLast(_.algorithm.name == algorithm).get

  def publicKey(keyId: String): Option[PublicKey] = keys.find(_.keyId == keyId).map(_.publicKey)

  private def signed(algorithm: String, audience: Vector[String], issuer: String, issuedAt: Instant): String =
    sign(signing(algorithm), claims(audience, issuer, issuedAt))

  private def sign(key: SigningKey, claims: Json): String =
    JwtSigner.sign(claims, key.algorithm, key.pair.getPrivate, Some(key.keyId)).fold(error => throw error.toThrowable, token => token)

  private def claims(audience: Vector[String], issuer: String, issuedAt: Instant): Json =
    val at = issuedAt.getEpochSecond

    Json.obj(
      "iss"            -> Json.str(issuer),
      "sub"            -> Json.str(Subject),
      "aud"            -> Json.strings(audience),
      "exp"            -> Json.num(at + Lifetime),
      "nbf"            -> Json.num(at),
      "iat"            -> Json.num(at),
      "auth_time"      -> Json.num(at - 600),
      "jti"            -> Json.str("b7c2e0a4-5d1f-4e8a-9c3b-1f2e3d4c5b6a"),
      "sid"            -> Json.str("3c9e8a7b-1d2f-4a5b-8c6d-7e8f9a0b1c2d"),
      "client_id"      -> Json.str("storefront"),
      "azp"            -> Json.str("storefront"),
      "scope"          -> Json.str("openid profile email orders:read orders:write"),
      "email"          -> Json.str("jane.doe@example.com"),
      "email_verified" -> Json.bool(true),
      "roles"          -> Json.strings(Vector("customer", "beta-tester", "support-read")),
      "tenant"         -> Json.obj("id" -> Json.str("acme-eu"), "plan" -> Json.str("business"), "region" -> Json.str("eu-west-1")),
    )
  end claims

  private def rsa(keyId: String): SigningKey = SigningKey(keyId, JwsAlgorithm.RS256, generate(JwsAlgorithm.RS256))

  private def ec(keyId: String): SigningKey = SigningKey(keyId, JwsAlgorithm.ES256, generate(JwsAlgorithm.ES256))

  private def generate(algorithm: JwsAlgorithm): KeyPair =
    if algorithm == JwsAlgorithm.RS256
    then
      val generator = KeyPairGenerator.getInstance("RSA")
      generator.initialize(2048)
      generator.generateKeyPair()
    else
      val generator = KeyPairGenerator.getInstance("EC")
      generator.initialize(ECGenParameterSpec("secp256r1"))
      generator.generateKeyPair()

  private def jwk(key: SigningKey): Json =
    val material = key.publicKey match
      case modulus: RSAPublicKey =>
        Vector("kty" -> Json.str("RSA"), "n" -> encoded(modulus.getModulus, 0), "e" -> encoded(modulus.getPublicExponent, 0))
      case point: ECPublicKey    =>
        Vector("kty" -> Json.str("EC"), "crv" -> Json.str("P-256"), "x" -> encoded(point.getW.getAffineX, 32), "y" -> encoded(point.getW.getAffineY, 32))
      case other                 => throw IllegalArgumentException(s"no JWK for ${other.getAlgorithm}")

    Json.Obj(Vector("kid" -> Json.str(key.keyId), "use" -> Json.str("sig"), "alg" -> Json.str(key.algorithm.name)) ++ material)

  private def encoded(value: BigInteger, length: Int): Json =
    val bytes  = value.toByteArray.dropWhile(_ == 0)
    val padded = Array.fill[Byte](math.max(0, length - bytes.length))(0) ++ bytes

    Json.str(Base64.getUrlEncoder.withoutPadding.encodeToString(padded))

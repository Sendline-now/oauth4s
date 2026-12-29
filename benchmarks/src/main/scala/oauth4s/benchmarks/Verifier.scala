package oauth4s.benchmarks

import java.util.Base64
import java.time.Instant
import java.nio.charset.StandardCharsets
import java.security.interfaces.{ECPrivateKey, ECPublicKey, RSAPrivateKey, RSAPublicKey}

import com.auth0.jwt.JWT
import org.jose4j.jwk.JsonWebKeySet
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jose.JWSAlgorithm
import com.auth0.jwt.algorithms.Algorithm
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jwa.AlgorithmConstraints
import pdi.jwt.algorithms.JwtAsymmetricAlgorithm
import org.jose4j.jwt.consumer.JwtConsumerBuilder
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import pdi.jwt.{AsymmetricJwk, JwtAlgorithm, JwtCirce, JwtOptions}
import org.jose4j.jwa.AlgorithmConstraints.ConstraintType
import org.jose4j.keys.resolvers.JwksVerificationKeyResolver
import com.auth0.jwt.interfaces.{ECDSAKeyProvider, RSAKeyProvider}
import com.nimbusds.jose.proc.{JWSVerificationKeySelector, SecurityContext}
import com.nimbusds.jwt.proc.{DefaultJWTClaimsVerifier, DefaultJWTProcessor}

import oauth4s.jwt.{Jwks, JwsAlgorithm, JwtValidation, JwtVerifier}

import scala.jdk.CollectionConverters.given

trait Verifier:
  def subject(token: String): Option[String]

object Verifier:
  val Leeway: Int = 60

  def named(library: String, keySet: String, algorithm: String): Verifier =
    library match
      case "oauth4s"   => Oauth4sVerifier(keySet)
      case "nimbus"    => NimbusVerifier(keySet)
      case "jose4j"    => Jose4jVerifier(keySet)
      case "jwt-scala" => JwtScalaVerifier(keySet)
      case "auth0"     => Auth0Verifier(algorithm)
      case other       => throw IllegalArgumentException(s"no verifier named $other")

  def checked(library: String, algorithm: String): Verifier =
    val verifier = named(library, Fixtures.keySet, algorithm)

    require(verifier.subject(Fixtures.token(algorithm)).contains(Fixtures.Subject), s"$library does not accept a valid $algorithm token")
    require(verifier.subject(Fixtures.forged(algorithm)).isEmpty, s"$library accepts a $algorithm token signed by another key")
    require(verifier.subject(Fixtures.otherAudience(algorithm)).isEmpty, s"$library accepts a $algorithm token for another audience")
    require(verifier.subject(Fixtures.otherIssuer(algorithm)).isEmpty, s"$library accepts a $algorithm token from another issuer")
    require(verifier.subject(Fixtures.expired(algorithm)).isEmpty, s"$library accepts an expired $algorithm token")
    verifier
  end checked

final class Oauth4sVerifier(keySet: String) extends Verifier:
  private val keys       = Jwks.parse(keySet).fold(error => throw error.toThrowable, parsed => parsed)
  private val validation = JwtValidation.of(Fixtures.Issuer, Fixtures.Audience).withAlgorithms(JwsAlgorithm.RS256, JwsAlgorithm.ES256)

  def subject(token: String): Option[String] = JwtVerifier.verify(token, keys, validation, Instant.now()).toOption.flatMap(_.claims.subject)

final class NimbusVerifier(keySet: String) extends Verifier:
  private val processor = DefaultJWTProcessor[SecurityContext]()
  private val accepted  = Set(JWSAlgorithm.RS256, JWSAlgorithm.ES256).asJava
  private val issuer    = JWTClaimsSet.Builder().issuer(Fixtures.Issuer).build()

  processor.setJWSKeySelector(JWSVerificationKeySelector[SecurityContext](accepted, ImmutableJWKSet[SecurityContext](JWKSet.parse(keySet))))
  processor.setJWTClaimsSetVerifier(DefaultJWTClaimsVerifier[SecurityContext](Fixtures.Audience, issuer, Set("exp").asJava))

  def subject(token: String): Option[String] =
    try Option(processor.process(token, null).getSubject)
    catch case _: Exception => None

final class Jose4jVerifier(keySet: String) extends Verifier:
  private val accepted = AlgorithmConstraints(ConstraintType.PERMIT, AlgorithmIdentifiers.RSA_USING_SHA256, AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256)

  private val consumer = JwtConsumerBuilder()
    .setRequireExpirationTime()
    .setAllowedClockSkewInSeconds(Verifier.Leeway)
    .setExpectedIssuer(Fixtures.Issuer)
    .setExpectedAudience(Fixtures.Audience)
    .setJwsAlgorithmConstraints(accepted)
    .setVerificationKeyResolver(JwksVerificationKeyResolver(JsonWebKeySet(keySet).getJsonWebKeys))
    .build()

  def subject(token: String): Option[String] =
    try Option(consumer.processToClaims(token).getSubject)
    catch case _: Exception => None

final class Auth0Verifier(algorithm: String) extends Verifier:
  private val signature = if algorithm == "RS256" then Algorithm.RSA256(Auth0Verifier.RsaKeys) else Algorithm.ECDSA256(Auth0Verifier.EcKeys)
  private val verifier  = JWT.require(signature).withIssuer(Fixtures.Issuer).withAudience(Fixtures.Audience).withClaimPresence("exp").acceptLeeway(Verifier.Leeway).build()

  def subject(token: String): Option[String] =
    try Option(verifier.verify(token).getSubject)
    catch case _: Exception => None

object Auth0Verifier:
  object RsaKeys extends RSAKeyProvider:
    def getPublicKeyById(keyId: String): RSAPublicKey = Fixtures.publicKey(keyId).collect { case key: RSAPublicKey => key }.orNull
    def getPrivateKey: RSAPrivateKey                  = null
    def getPrivateKeyId: String                       = null

  object EcKeys extends ECDSAKeyProvider:
    def getPublicKeyById(keyId: String): ECPublicKey = Fixtures.publicKey(keyId).collect { case key: ECPublicKey => key }.orNull
    def getPrivateKey: ECPrivateKey                  = null
    def getPrivateKeyId: String                      = null

final class JwtScalaVerifier(keySet: String) extends Verifier:
  private val keys       = JwtCirce.parseJwkSet(keySet)
  private val algorithms = Seq[JwtAsymmetricAlgorithm](JwtAlgorithm.RS256, JwtAlgorithm.ES256)
  private val options    = JwtOptions(leeway = Verifier.Leeway.toLong)

  def subject(token: String): Option[String] =
    for
      key   <- keyId(token).flatMap(keys.find).collect { case found: AsymmetricJwk => found }
      claim <- JwtCirce.decode(token, key.publicKey, algorithms, options).toOption
      if claim.expiration.nonEmpty && claim.issuer.contains(Fixtures.Issuer) && claim.audience.exists(_.contains(Fixtures.Audience))
      found <- claim.subject
    yield found

  private def keyId(token: String): Option[String] =
    val header = String(Base64.getUrlDecoder.decode(token.substring(0, token.indexOf('.'))), StandardCharsets.UTF_8)

    JwtCirce.parseHeader(header).keyId

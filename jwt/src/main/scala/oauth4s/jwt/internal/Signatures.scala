package oauth4s.jwt.internal

import javax.crypto.{Mac, SecretKey}
import javax.crypto.spec.SecretKeySpec
import java.security.interfaces.{ECKey, RSAKey}
import java.security.{AlgorithmParameters, GeneralSecurityException, Key, KeyFactory, MessageDigest, PrivateKey, PublicKey, Signature}
import java.security.spec.{ECGenParameterSpec, ECParameterSpec, ECPoint, ECPublicKeySpec, MGF1ParameterSpec, PSSParameterSpec, RSAPublicKeySpec}

import oauth4s.jwt.JwsAlgorithm.Family
import oauth4s.jwt.{JwkKey, JwsAlgorithm, JwtError}

private[jwt] object Signatures:
  private val MinRsaBits = 2048

  def compile(algorithm: JwsAlgorithm, key: JwkKey): Either[JwtError, Key] =
    val compiled = key match
      case JwkKey.Symmetric(secret) if algorithm.family == Family.Hmac => attempt(SecretKeySpec(secret.toArray, algorithm.jca))
      case JwkKey.Rsa(modulus, exponent) if isRsa(algorithm)           =>
        attempt(KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(modulus.bigInteger, exponent.bigInteger)))
      case JwkKey.Ec(curve, x, y) if algorithm.family == Family.Ec     => ecKey(algorithm, curve, x, y)
      case _                                                           => Left(JwtError.InvalidKey(s"it is not a key for ${algorithm.name}"))

    compiled.flatMap(strong(algorithm, _))
  end compile

  def verify(algorithm: JwsAlgorithm, key: Key, input: Array[Byte], provided: Array[Byte]): Boolean =
    try
      key match
        case secret: SecretKey                                                            => MessageDigest.isEqual(mac(algorithm, secret, input), provided)
        case _ if provided.length != signatureBytes(algorithm).getOrElse(provided.length) => false
        case public: PublicKey                                                            =>
          val verifier = signature(algorithm)
          verifier.initVerify(public)
          verifier.update(input)
          verifier.verify(provided)
        case _                                                                            => false
    catch case _: GeneralSecurityException => false

  def sign(algorithm: JwsAlgorithm, key: Key, input: Array[Byte]): Either[JwtError, Array[Byte]] =
    key match
      case secret: SecretKey if algorithm.family == Family.Hmac   => strong(algorithm, secret).flatMap(_ => attempt(mac(algorithm, secret, input)))
      case signing: PrivateKey if algorithm.family != Family.Hmac =>
        strong(algorithm, signing).flatMap { _ =>
          attempt {
            val signer = signature(algorithm)
            signer.initSign(signing)
            signer.update(input)
            signer.sign()
          }
        }
      case _                                                      => Left(JwtError.InvalidKey(s"it is not a signing key for ${algorithm.name}"))

  private def strong(algorithm: JwsAlgorithm, key: Key): Either[JwtError, Key] =
    key match
      case rsa: RSAKey if rsa.getModulus.bitLength < MinRsaBits                                     =>
        Left(JwtError.InvalidKey(s"an RSA key needs at least $MinRsaBits bits, this one has ${rsa.getModulus.bitLength}"))
      case ec: ECKey if algorithm.family == Family.Ec && ec.getParams.getOrder != order(algorithm)  =>
        Left(JwtError.InvalidKey(s"${algorithm.name} needs a key on ${curveOf(algorithm)._1}"))
      case secret: SecretKey if Option(secret.getEncoded).exists(_.length < digestBytes(algorithm)) =>
        Left(JwtError.InvalidKey(s"${algorithm.name} needs a secret of at least ${digestBytes(algorithm)} bytes"))
      case _                                                                                        => Right(key)

  private def signature(algorithm: JwsAlgorithm): Signature =
    val instance = Signature.getInstance(algorithm.jca)

    if algorithm.family == Family.Pss then
      instance.setParameter(PSSParameterSpec(algorithm.digest, "MGF1", MGF1ParameterSpec(algorithm.digest), digestBytes(algorithm), 1))

    instance

  private def mac(algorithm: JwsAlgorithm, key: SecretKey, input: Array[Byte]): Array[Byte] =
    val instance = Mac.getInstance(algorithm.jca)
    instance.init(key)
    instance.doFinal(input)

  private def ecKey(algorithm: JwsAlgorithm, curve: String, x: BigInt, y: BigInt): Either[JwtError, PublicKey] =
    val (expected, _) = curveOf(algorithm)

    if expected == curve
    then attempt(KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x.bigInteger, y.bigInteger), parameters(algorithm))))
    else Left(JwtError.InvalidKey(s"${algorithm.name} needs a key on $expected, this one is on $curve"))

  private def parameters(algorithm: JwsAlgorithm): ECParameterSpec =
    val instance = AlgorithmParameters.getInstance("EC")
    instance.init(ECGenParameterSpec(curveOf(algorithm)._2))
    instance.getParameterSpec(classOf[ECParameterSpec])

  private def order(algorithm: JwsAlgorithm): java.math.BigInteger = parameters(algorithm).getOrder

  private def curveOf(algorithm: JwsAlgorithm): (String, String) =
    algorithm match
      case JwsAlgorithm.ES384 => ("P-384", "secp384r1")
      case JwsAlgorithm.ES512 => ("P-521", "secp521r1")
      case _                  => ("P-256", "secp256r1")

  private def digestBytes(algorithm: JwsAlgorithm): Int = algorithm.name.takeRight(3).toInt / 8

  private def signatureBytes(algorithm: JwsAlgorithm): Option[Int] =
    Option.when(algorithm.family == Family.Ec)(2 * ((order(algorithm).bitLength + 7) / 8))

  private def isRsa(algorithm: JwsAlgorithm): Boolean = algorithm.family == Family.Rsa || algorithm.family == Family.Pss

  private def attempt[A](body: => A): Either[JwtError, A] =
    try Right(body)
    catch
      case error: GeneralSecurityException => Left(JwtError.InvalidKey(Option(error.getMessage).getOrElse(error.getClass.getName)))
      case error: IllegalArgumentException => Left(JwtError.InvalidKey(Option(error.getMessage).getOrElse(error.getClass.getName)))

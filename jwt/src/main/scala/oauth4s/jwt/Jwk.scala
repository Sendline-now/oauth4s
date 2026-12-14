package oauth4s.jwt

import java.security.Key
import java.util.concurrent.ConcurrentHashMap

import oauth4s.internal.Base64Url
import oauth4s.json.{Json, JsonCodec}
import oauth4s.jwt.JwsAlgorithm.Family
import oauth4s.jwt.internal.Signatures

enum JwkKey:
  case Rsa(modulus: BigInt, exponent: BigInt)
  case Ec(curve: String, x: BigInt, y: BigInt)
  case Symmetric(secret: Vector[Byte])
  case Unsupported(keyType: String)

  override def toString: String =
    this match
      case Rsa(modulus, _)      => s"Rsa(${modulus.bitLength} bits)"
      case Ec(curve, _, _)      => s"Ec($curve)"
      case Symmetric(_)         => "Symmetric"
      case Unsupported(keyType) => s"Unsupported($keyType)"

final class Jwk private (
    val key: JwkKey,
    val keyId: Option[String],
    val algorithm: Option[String],
    val use: Option[String],
    val operations: Vector[String],
    val issuer: Option[String],
):
  private val compiledKeys = ConcurrentHashMap[JwsAlgorithm, Either[JwtError, Key]]()

  def isSigningKey: Boolean = use.forall(_ == "sig") && (operations.isEmpty || operations.contains("verify"))

  def supports(expected: JwsAlgorithm): Boolean =
    val fits = key match
      case JwkKey.Rsa(_, _)      => expected.family == Family.Rsa || expected.family == Family.Pss
      case JwkKey.Ec(_, _, _)    => expected.family == Family.Ec
      case JwkKey.Symmetric(_)   => expected.family == Family.Hmac
      case JwkKey.Unsupported(_) => false

    fits && algorithm.forall(_ == expected.name)
  end supports

  def withKey(value: JwkKey): Jwk = copy(key = value)

  def withKeyId(value: Option[String]): Jwk = copy(keyId = value)

  def withAlgorithm(value: Option[String]): Jwk = copy(algorithm = value)

  def withUse(value: Option[String]): Jwk = copy(use = value)

  def withOperations(value: Vector[String]): Jwk = copy(operations = value)

  def withIssuer(value: Option[String]): Jwk = copy(issuer = value)

  private[jwt] def compiled(algorithm: JwsAlgorithm): Either[JwtError, Key] =
    compiledKeys.computeIfAbsent(algorithm, Signatures.compile(_, key))

  private[jwt] def serves(claims: JwtClaims): Boolean =
    issuer.forall { pattern =>
      val expected = claims.string("tid").fold(pattern)(pattern.replace(Jwk.TenantPlaceholder, _))

      claims.issuer.contains(expected)
    }

  override def equals(other: Any): Boolean =
    other match
      case that: Jwk => fields == that.fields
      case _         => false

  override def hashCode: Int = fields.hashCode

  override def toString: String = s"Jwk($key, keyId = $keyId, algorithm = $algorithm, use = $use)"

  private def fields: Vector[Any] = Vector[Any](key, keyId, algorithm, use, operations, issuer)

  private def copy(
      key: JwkKey = key,
      keyId: Option[String] = keyId,
      algorithm: Option[String] = algorithm,
      use: Option[String] = use,
      operations: Vector[String] = operations,
      issuer: Option[String] = issuer,
  ): Jwk =
    new Jwk(
      key = key,
      keyId = keyId,
      algorithm = algorithm,
      use = use,
      operations = operations,
      issuer = issuer,
    )

object Jwk:
  private val TenantPlaceholder = "{tenantid}"

  def apply(key: JwkKey): Jwk = new Jwk(key, None, None, None, Vector.empty, None)

  def symmetric(secret: Array[Byte], keyId: Option[String] = None): Jwk = apply(JwkKey.Symmetric(secret.toVector)).withKeyId(keyId).withUse(Some("sig"))

  def fromJson(json: Json): Either[JwtError, Jwk] =
    for
      keyType <- json.string("kty").toRight(JwtError.InvalidKey("it has no 'kty'"))
      key     <- material(json, keyType)
    yield new Jwk(
      key = key,
      keyId = json.string("kid"),
      algorithm = json.string("alg"),
      use = json.string("use"),
      operations = json.strings("key_ops"),
      issuer = json.string("issuer").filter(_.startsWith("https://")),
    )

  private def material(json: Json, keyType: String): Either[JwtError, JwkKey] =
    keyType match
      case "RSA" =>
        for
          modulus  <- number(json, "n")
          exponent <- number(json, "e")
        yield JwkKey.Rsa(modulus, exponent)
      case "EC"  =>
        for
          curve <- json.string("crv").toRight(JwtError.InvalidKey("an EC key needs 'crv'"))
          x     <- number(json, "x")
          y     <- number(json, "y")
        yield JwkKey.Ec(curve, x, y)
      case "oct" => bytes(json, "k").map(secret => JwkKey.Symmetric(secret.toVector))
      case other => Right(JwkKey.Unsupported(other))

  private def number(json: Json, name: String): Either[JwtError, BigInt] = bytes(json, name).map(BigInt(1, _))

  private def bytes(json: Json, name: String): Either[JwtError, Array[Byte]] =
    json.string(name).flatMap(Base64Url.decode).toRight(JwtError.InvalidKey(s"'$name' is missing or is not base64url"))

final case class Jwks(keys: Vector[Jwk]):
  private lazy val usable = keys.filter(_.isSigningKey)
  private lazy val byId   = usable.groupBy(_.keyId)

  def find(keyId: String): Option[Jwk] = keys.find(_.keyId.contains(keyId))

  def candidates(keyId: Option[String], algorithm: JwsAlgorithm): Vector[Jwk] =
    keyId.fold(usable)(_ => byId.getOrElse(keyId, Vector.empty)).filter(_.supports(algorithm))

object Jwks:
  val empty: Jwks = Jwks(Vector.empty)

  def of(keys: Jwk*): Jwks = Jwks(keys.toVector)

  def fromJson(json: Json): Either[JwtError, Jwks] =
    json.array("keys").toRight(JwtError.Malformed("a key set needs a 'keys' array")).map(values => Jwks(values.flatMap(Jwk.fromJson(_).toOption)))

  def parse(text: String)(using codec: JsonCodec): Either[JwtError, Jwks] =
    codec.parse(text).left.map(error => JwtError.Malformed(s"the key set is not JSON: ${error.message}")).flatMap(fromJson)

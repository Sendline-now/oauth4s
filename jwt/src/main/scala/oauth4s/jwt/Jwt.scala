package oauth4s.jwt

import java.time.Instant

import oauth4s.internal.{Base64Url, Fields}
import oauth4s.json.{Json, JsonCodec, JsonDecoder, JsonError}

final case class JwtHeader(
    algorithm: String,
    keyId: Option[String],
    tokenType: Option[String],
    raw: Json,
):
  override def toString: String = s"JwtHeader(algorithm = $algorithm, keyId = $keyId, tokenType = $tokenType)"

final case class JwtClaims(raw: Json):
  def claim(name: String): Option[Json]                              = raw.field(name)
  def string(name: String): Option[String]                           = raw.string(name)
  def flag(name: String): Option[Boolean]                            = Fields.flag(raw, name)
  def instant(name: String): Option[Instant]                         = raw.field(name).flatMap(Fields.pointInTime)
  def issuer: Option[String]                                         = raw.string("iss")
  def subject: Option[String]                                        = raw.string("sub")
  def audience: Vector[String]                                       = Fields.stringOrStrings(raw, "aud")
  def expiresAt: Option[Instant]                                     = instant("exp")
  def notBefore: Option[Instant]                                     = instant("nbf")
  def issuedAt: Option[Instant]                                      = instant("iat")
  def tokenId: Option[String]                                        = raw.string("jti")
  def nonce: Option[String]                                          = raw.string("nonce")
  def decode[A](using decoder: JsonDecoder[A]): Either[JsonError, A] = decoder.decode(raw)

  override def toString: String = s"JwtClaims(${raw.asObject.toVector.flatten.map(_._1).mkString(", ")})"

final class Jwt private[jwt] (val header: JwtHeader, val claims: JwtClaims):

  override def equals(other: Any): Boolean =
    other match
      case that: Jwt => header == that.header && claims == that.claims
      case _         => false

  override def hashCode: Int = Vector[Any](header, claims).hashCode

  override def toString: String = s"Jwt($header, $claims)"

final class UnverifiedJwt private (
    val header: JwtHeader,
    val claims: JwtClaims,
    private[jwt] val signature: Array[Byte],
    private[jwt] val signingInput: String,
):
  override def toString: String = s"UnverifiedJwt($header, $claims)"

object UnverifiedJwt:
  private val Parts = 3

  def parse(token: String)(using JsonCodec): Either[JwtError, UnverifiedJwt] =
    val text   = token.trim
    val first  = text.indexOf('.')
    val second = text.indexOf('.', first + 1)

    if first < 0 || second < 0 || text.indexOf('.', second + 1) >= 0
    then Left(JwtError.Malformed(s"a signed token has $Parts parts, this one has ${text.count(_ == '.') + 1}"))
    else
      for
        header    <- part(text.substring(0, first), "header")
        claims    <- part(text.substring(first + 1, second), "claims")
        algorithm <- headerText(header, "alg").flatMap(_.toRight(JwtError.Malformed("the header has no 'alg'")))
        keyId     <- headerText(header, "kid")
        tokenType <- headerText(header, "typ")
        signature <- Base64Url.decodeUnpadded(text.substring(second + 1)).toRight(JwtError.Malformed("the signature is not base64url"))
      yield new UnverifiedJwt(JwtHeader(algorithm, keyId, tokenType, header), JwtClaims(claims), signature, text.substring(0, second))
  end parse

  private def headerText(header: Json, name: String): Either[JwtError, Option[String]] =
    header.field(name) match
      case None                  => Right(None)
      case Some(Json.Str(value)) => Right(Some(value))
      case Some(_)               => Left(JwtError.Malformed(s"the header's '$name' is not a string"))

  private def part(encoded: String, name: String)(using codec: JsonCodec): Either[JwtError, Json] =
    for
      text <- Base64Url.decodeText(encoded).toRight(JwtError.Malformed(s"the $name is not UTF-8 in base64url"))
      json <- codec.parse(text).left.map(error => JwtError.Malformed(s"the $name is not JSON: ${error.message}"))
      _    <- json.asObject.toRight(JwtError.Malformed(s"the $name is not a JSON object"))
    yield json

package oauth4s

import java.time.Instant

import oauth4s.json.Json
import oauth4s.internal.Fields

final class Introspection private (
    val active: Boolean,
    val scope: Option[Scope],
    val clientId: Option[ClientId],
    val username: Option[String],
    val tokenType: Option[TokenType],
    val expiresAt: Option[Instant],
    val issuedAt: Option[Instant],
    val notBefore: Option[Instant],
    val subject: Option[String],
    val audience: Vector[String],
    val issuer: Option[String],
    val tokenId: Option[String],
    val raw: Json,
):
  def withActive(value: Boolean): Introspection = copy(active = value)

  def withScope(value: Option[Scope]): Introspection = copy(scope = value)

  def withClientId(value: Option[ClientId]): Introspection = copy(clientId = value)

  def withUsername(value: Option[String]): Introspection = copy(username = value)

  def withTokenType(value: Option[TokenType]): Introspection = copy(tokenType = value)

  def withExpiresAt(value: Option[Instant]): Introspection = copy(expiresAt = value)

  def withIssuedAt(value: Option[Instant]): Introspection = copy(issuedAt = value)

  def withNotBefore(value: Option[Instant]): Introspection = copy(notBefore = value)

  def withSubject(value: Option[String]): Introspection = copy(subject = value)

  def withAudience(value: Vector[String]): Introspection = copy(audience = value)

  def withIssuer(value: Option[String]): Introspection = copy(issuer = value)

  def withTokenId(value: Option[String]): Introspection = copy(tokenId = value)

  def withRaw(value: Json): Introspection = copy(raw = value)

  override def equals(other: Any): Boolean =
    other match
      case that: Introspection => fields == that.fields
      case _                   => false

  override def hashCode: Int = fields.hashCode

  override def toString: String =
    s"Introspection(active = $active, scope = ${scope.map(_.render)}, clientId = ${clientId.map(_.value)}, expiresAt = $expiresAt)"

  private def fields: Vector[Any] =
    Vector[Any](active, scope, clientId, username, tokenType, expiresAt, issuedAt, notBefore, subject, audience, issuer, tokenId, raw)

  private def copy(
      active: Boolean = active,
      scope: Option[Scope] = scope,
      clientId: Option[ClientId] = clientId,
      username: Option[String] = username,
      tokenType: Option[TokenType] = tokenType,
      expiresAt: Option[Instant] = expiresAt,
      issuedAt: Option[Instant] = issuedAt,
      notBefore: Option[Instant] = notBefore,
      subject: Option[String] = subject,
      audience: Vector[String] = audience,
      issuer: Option[String] = issuer,
      tokenId: Option[String] = tokenId,
      raw: Json = raw,
  ): Introspection =
    new Introspection(
      active = active,
      scope = scope,
      clientId = clientId,
      username = username,
      tokenType = tokenType,
      expiresAt = expiresAt,
      issuedAt = issuedAt,
      notBefore = notBefore,
      subject = subject,
      audience = audience,
      issuer = issuer,
      tokenId = tokenId,
      raw = raw,
    )

object Introspection:

  def apply(active: Boolean): Introspection =
    new Introspection(
      active = active,
      scope = None,
      clientId = None,
      username = None,
      tokenType = None,
      expiresAt = None,
      issuedAt = None,
      notBefore = None,
      subject = None,
      audience = Vector.empty,
      issuer = None,
      tokenId = None,
      raw = Json.empty,
    )

  def fromJson(json: Json): Either[OAuthError, Introspection] =
    for
      active    <- json.boolean("active").toRight(OAuthError.MissingField("active"))
      scope     <- Fields.scope(json, Scope.Separator)
      expiresAt <- Fields.instant(json, "exp")
      issuedAt  <- Fields.instant(json, "iat")
      notBefore <- Fields.instant(json, "nbf")
    yield new Introspection(
      active = active,
      scope = scope,
      clientId = Fields.optional(json, "client_id").map(ClientId(_)),
      username = Fields.optional(json, "username"),
      tokenType = Fields.optional(json, "token_type").map(TokenType.parse),
      expiresAt = expiresAt,
      issuedAt = issuedAt,
      notBefore = notBefore,
      subject = Fields.optional(json, "sub"),
      audience = Fields.stringOrStrings(json, "aud"),
      issuer = Fields.optional(json, "iss"),
      tokenId = Fields.optional(json, "jti"),
      raw = json,
    )

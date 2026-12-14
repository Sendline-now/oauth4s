package oauth4s

import java.time.Instant

import scala.concurrent.duration.FiniteDuration

import oauth4s.json.Json
import oauth4s.internal.Fields

final class TokenResponse private (
    val accessToken: AccessToken,
    val tokenType: TokenType,
    val expiresIn: Option[FiniteDuration],
    val refreshToken: Option[RefreshToken],
    val scope: Option[Scope],
    val idToken: Option[IdToken],
    val issuedAt: Instant,
    val raw: Json,
):
  def expiresAt: Option[Instant] = expiresIn.map(lifetime => issuedAt.plusMillis(lifetime.toMillis))

  def expiresWithin(leeway: FiniteDuration, now: Instant): Boolean = expiresAt.exists(expiry => !expiry.isAfter(now.plusMillis(leeway.toMillis)))

  def isExpired(now: Instant): Boolean = expiresAt.exists(expiry => !expiry.isAfter(now))

  def bearer: Either[OAuthError, AccessToken] =
    Either.cond(tokenType == TokenType.Bearer, accessToken, OAuthError.UnsupportedTokenType(tokenType))

  def withAccessToken(value: AccessToken): TokenResponse = copy(accessToken = value)

  def withTokenType(value: TokenType): TokenResponse = copy(tokenType = value)

  def withExpiresIn(value: Option[FiniteDuration]): TokenResponse = copy(expiresIn = value)

  def withRefreshToken(value: Option[RefreshToken]): TokenResponse = copy(refreshToken = value)

  def withScope(value: Option[Scope]): TokenResponse = copy(scope = value)

  def withIdToken(value: Option[IdToken]): TokenResponse = copy(idToken = value)

  def withIssuedAt(value: Instant): TokenResponse = copy(issuedAt = value)

  def withRaw(value: Json): TokenResponse = copy(raw = value)

  def toJson: Json = toJsonWith()

  def toJsonWith(extras: String*): Json =
    val standard =
      Vector(
        Some("access_token" -> Json.str(accessToken.value)),
        Some("token_type"   -> Json.str(tokenType.value)),
        expiresIn.map(lifetime => "expires_in" -> Fields.decimal(lifetime)),
        refreshToken.map(token => "refresh_token" -> Json.str(token.value)),
        scope.map(granted => "scope" -> Json.str(granted.render)),
        idToken.map(token => "id_token" -> Json.str(token.value)),
        Some("issued_at"    -> Fields.decimal(issuedAt)),
      ).flatten

    val known = standard.map(_._1)

    Json.Obj(standard ++ extras.distinct.filterNot(known.contains).flatMap(name => raw.field(name).map(name -> _)))
  end toJsonWith

  override def equals(other: Any): Boolean =
    other match
      case that: TokenResponse => fields == that.fields
      case _                   => false

  override def hashCode: Int = fields.hashCode

  override def toString: String =
    s"TokenResponse(tokenType = ${tokenType.value}, expiresIn = $expiresIn, scope = ${scope.map(_.render)}, refreshable = ${refreshToken.isDefined}, issuedAt = $issuedAt)"

  private def fields: Vector[Any] = Vector[Any](accessToken, tokenType, expiresIn, refreshToken, scope, idToken, issuedAt, raw)

  private def copy(
      accessToken: AccessToken = accessToken,
      tokenType: TokenType = tokenType,
      expiresIn: Option[FiniteDuration] = expiresIn,
      refreshToken: Option[RefreshToken] = refreshToken,
      scope: Option[Scope] = scope,
      idToken: Option[IdToken] = idToken,
      issuedAt: Instant = issuedAt,
      raw: Json = raw,
  ): TokenResponse =
    new TokenResponse(
      accessToken = accessToken,
      tokenType = tokenType,
      expiresIn = expiresIn,
      refreshToken = refreshToken,
      scope = scope,
      idToken = idToken,
      issuedAt = issuedAt,
      raw = raw,
    )

object TokenResponse:

  def apply(accessToken: AccessToken, issuedAt: Instant): TokenResponse =
    new TokenResponse(
      accessToken = accessToken,
      tokenType = TokenType.Bearer,
      expiresIn = None,
      refreshToken = None,
      scope = None,
      idToken = None,
      issuedAt = issuedAt,
      raw = Json.empty,
    )

  def fromJson(json: Json, issuedAt: Instant, scopeSeparator: String = Scope.Separator): Either[OAuthError, TokenResponse] =
    for
      accessToken  <- Fields.required(json, "access_token")
      tokenType    <- Fields.text(json, "token_type")
      expiresIn    <- Fields.seconds(json, "expires_in")
      refreshToken <- Fields.text(json, "refresh_token")
      scope        <- Fields.scope(json, scopeSeparator)
      idToken      <- Fields.text(json, "id_token")
    yield new TokenResponse(
      accessToken = AccessToken(accessToken),
      tokenType = tokenType.fold(TokenType.Bearer)(TokenType.parse),
      expiresIn = expiresIn,
      refreshToken = refreshToken.map(RefreshToken(_)),
      scope = scope,
      idToken = idToken.map(IdToken(_)),
      issuedAt = issuedAt,
      raw = json,
    )

  def fromJson(json: Json): Either[OAuthError, TokenResponse] =
    Fields.instant(json, "issued_at").flatMap(_.toRight(OAuthError.MissingField("issued_at"))).flatMap(fromJson(json, _))

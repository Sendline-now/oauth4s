package oauth4s.jwt

import java.time.Instant

import scala.concurrent.duration.{FiniteDuration, SECONDS}

import oauth4s.json.Json
import oauth4s.internal.Fields

final class JwtValidation private (
    val issuers: Set[String],
    val audience: Option[String],
    val algorithms: Set[JwsAlgorithm],
    val types: Set[String],
    val required: Vector[String],
    val leeway: FiniteDuration,
    val checks: Vector[JwtClaims => Either[JwtError, Unit]],
):
  def withIssuer(accepted: String, others: String*): JwtValidation = copy(issuers = others.toSet + accepted)

  def withIssuerCheck(check: JwtClaims => Either[JwtError, Unit]): JwtValidation = copy(issuers = Set.empty, checks = checks :+ check)

  def withAudience(value: String): JwtValidation = copy(audience = Some(value))

  def withAlgorithms(accepted: JwsAlgorithm, others: JwsAlgorithm*): JwtValidation = copy(algorithms = others.toSet + accepted)

  def withType(accepted: String, others: String*): JwtValidation = copy(types = others.toSet + accepted)

  def withRequired(claims: String*): JwtValidation = copy(required = (required ++ claims).distinct)

  def withLeeway(value: FiniteDuration): JwtValidation = copy(leeway = value)

  def withoutExpiry: JwtValidation = copy(required = required.filterNot(_ == "exp"))

  def withCheck(check: JwtClaims => Either[JwtError, Unit]): JwtValidation = copy(checks = checks :+ check)

  def withNonce(expected: String): JwtValidation =
    withCheck(claims => Either.cond(claims.nonce.contains(expected), (), JwtError.NonceMismatch))

  private[jwt] def typed(header: JwtHeader): Either[JwtError, Unit] =
    Either.cond(
      types.isEmpty || header.tokenType.map(JwtValidation.mediaType).exists(types.map(JwtValidation.mediaType)),
      (),
      JwtError.UnexpectedType(types, header.tokenType)
    )

  private[jwt] def accepts(claims: JwtClaims, now: Instant): Either[JwtError, Unit] =
    val early = leeway.toMillis

    for
      _         <- first(required)(claim => Either.cond(claims.claim(claim).exists(JwtValidation.isPresent), (), JwtError.MissingClaim(claim)))
      expiresAt <- JwtValidation.instant(claims, "exp")
      notBefore <- JwtValidation.instant(claims, "nbf")
      _         <- JwtValidation.instant(claims, "iat")
      _         <- JwtValidation.audience(claims)
      _         <- expiresAt.filterNot(expiry => now.isBefore(expiry.plusMillis(early))).map(JwtError.Expired(_)).toLeft(())
      _         <- notBefore.filter(from => now.isBefore(from.minusMillis(early))).map(JwtError.NotYetValid(_)).toLeft(())
      _         <- Either.cond(issuers.isEmpty || claims.issuer.exists(issuers), (), JwtError.IssuerMismatch(issuers, claims.issuer))
      _         <- audience.filterNot(claims.audience.contains).map(JwtError.AudienceMismatch(_, claims.audience)).toLeft(())
      _         <- first(checks)(check => check(claims))
    yield ()
  end accepts

  private def first[A](values: Vector[A])(check: A => Either[JwtError, Unit]): Either[JwtError, Unit] =
    values.iterator.map(check).find(_.isLeft).getOrElse(Right(()))

  private def copy(
      issuers: Set[String] = issuers,
      audience: Option[String] = audience,
      algorithms: Set[JwsAlgorithm] = algorithms,
      types: Set[String] = types,
      required: Vector[String] = required,
      leeway: FiniteDuration = leeway,
      checks: Vector[JwtClaims => Either[JwtError, Unit]] = checks,
  ): JwtValidation =
    new JwtValidation(
      issuers = issuers,
      audience = audience,
      algorithms = algorithms,
      types = types,
      required = required,
      leeway = leeway,
      checks = checks,
    )

object JwtValidation:
  val AccessTokenType: String = "at+jwt"

  val default: JwtValidation =
    new JwtValidation(
      issuers = Set.empty,
      audience = None,
      algorithms = JwsAlgorithm.Asymmetric,
      types = Set.empty,
      required = Vector("exp"),
      leeway = FiniteDuration(60, SECONDS),
      checks = Vector.empty,
    )

  def of(issuer: String, audience: String): JwtValidation = default.withIssuer(issuer).withAudience(audience)

  def accessToken(issuer: String, audience: String): JwtValidation =
    of(issuer, audience).withType(AccessTokenType).withRequired("iss", "aud", "sub", "client_id", "iat", "jti")

  private def mediaType(name: String): String = name.toLowerCase.stripPrefix("application/")

  private def isPresent(value: Json): Boolean = value != Json.Null && !value.asString.contains("")

  private def instant(claims: JwtClaims, name: String): Either[JwtError, Option[Instant]] =
    claims.claim(name) match
      case None        => Right(None)
      case Some(value) => Fields.pointInTime(value).map(Some(_)).toRight(JwtError.InvalidClaim(name, "it is not a point in time"))

  private def audience(claims: JwtClaims): Either[JwtError, Unit] =
    claims.claim("aud") match
      case None | Some(Json.Str(_))                                     => Right(())
      case Some(Json.Arr(values)) if values.forall(_.asString.nonEmpty) => Right(())
      case Some(_)                                                      => Left(JwtError.InvalidClaim("aud", "it is neither a string nor a list of strings"))

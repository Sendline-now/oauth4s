package oauth4s.oidc

import scala.concurrent.duration.FiniteDuration

import oauth4s.jwt.{JwksSource, JwsAlgorithm, JwtValidation}
import oauth4s.{Issuer, OAuthClientConfig, OAuthError, ServerMetadata}

final class OidcConfig private (
    val client: OAuthClientConfig,
    val issuer: Issuer,
    val validation: JwtValidation,
    val trustedAudiences: Set[String],
    val keysLifetime: FiniteDuration,
    val keysCooldown: FiniteDuration,
):
  def withClient(adjust: OAuthClientConfig => OAuthClientConfig): OidcConfig = copy(client = adjust(client))

  def withValidation(adjust: JwtValidation => JwtValidation): OidcConfig = copy(validation = adjust(validation))

  def trustingAudiences(names: String*): OidcConfig = copy(trustedAudiences = trustedAudiences ++ names)

  def withKeysLifetime(value: FiniteDuration): OidcConfig = copy(keysLifetime = value)

  def withKeysCooldown(value: FiniteDuration): OidcConfig = copy(keysCooldown = value)

  override def toString: String = s"OidcConfig(issuer = ${issuer.value}, client = $client)"

  private def copy(
      client: OAuthClientConfig = client,
      validation: JwtValidation = validation,
      trustedAudiences: Set[String] = trustedAudiences,
      keysLifetime: FiniteDuration = keysLifetime,
      keysCooldown: FiniteDuration = keysCooldown,
  ): OidcConfig =
    new OidcConfig(
      client = client,
      issuer = issuer,
      validation = validation,
      trustedAudiences = trustedAudiences,
      keysLifetime = keysLifetime,
      keysCooldown = keysCooldown,
    )

object OidcConfig:

  def apply(client: OAuthClientConfig, issuer: Issuer): OidcConfig =
    new OidcConfig(
      client = if client.issuer.contains(issuer) then client else client.withIssuer(issuer),
      issuer = issuer,
      validation = JwtValidation.of(issuer.value, client.clientId.value).withRequired("iss", "sub", "iat"),
      trustedAudiences = Set.empty,
      keysLifetime = JwksSource.DefaultLifetime,
      keysCooldown = JwksSource.DefaultCooldown,
    )

  def fromMetadata(metadata: ServerMetadata, client: OAuthClientConfig): Either[OAuthError, OidcConfig] =
    for
      _          <- metadata.jwksUri.toRight(OAuthError.MissingField("jwks_uri"))
      algorithms <- signing(metadata)
    yield algorithms match
      case first +: others => apply(client, metadata.issuer).withValidation(_.withAlgorithms(first, others*))
      case _               => apply(client, metadata.issuer)

  private def signing(metadata: ServerMetadata): Either[OAuthError, Vector[JwsAlgorithm]] =
    val offered  = metadata.idTokenSigningAlgValuesSupported
    val accepted = offered.flatMap(JwsAlgorithm.parse).filter(JwsAlgorithm.Asymmetric)

    Either.cond(offered.isEmpty || accepted.nonEmpty, accepted, OAuthError.MalformedResponse("the server signs ID tokens with no algorithm this library accepts"))

package oauth4s

import oauth4s.json.Json
import oauth4s.internal.Fields

final class ServerMetadata private (
    val issuer: Issuer,
    val authorizationEndpoint: Option[Endpoint],
    val tokenEndpoint: Option[Endpoint],
    val deviceAuthorizationEndpoint: Option[Endpoint],
    val revocationEndpoint: Option[Endpoint],
    val introspectionEndpoint: Option[Endpoint],
    val userInfoEndpoint: Option[Endpoint],
    val jwksUri: Option[Endpoint],
    val endSessionEndpoint: Option[Endpoint],
    val scopesSupported: Vector[String],
    val grantTypesSupported: Vector[String],
    val responseTypesSupported: Vector[String],
    val codeChallengeMethodsSupported: Vector[String],
    val tokenEndpointAuthMethodsSupported: Vector[String],
    val idTokenSigningAlgValuesSupported: Vector[String],
    val issuerParameterSupported: Boolean,
    val raw: Json,
):
  def supportsPkce: Boolean = codeChallengeMethodsSupported.contains(PkceMethod.S256.value)

  def supportsGrant(grant: GrantType): Boolean =
    if grantTypesSupported.isEmpty
    then ServerMetadata.DefaultGrants.contains(grant.value)
    else grantTypesSupported.contains(grant.value)

  def supportsScope(token: String): Boolean = scopesSupported.isEmpty || scopesSupported.contains(token)

  def withIssuer(value: Issuer): ServerMetadata = copy(issuer = value)

  def withAuthorizationEndpoint(value: Option[Endpoint]): ServerMetadata = copy(authorizationEndpoint = value)

  def withTokenEndpoint(value: Option[Endpoint]): ServerMetadata = copy(tokenEndpoint = value)

  def withDeviceAuthorizationEndpoint(value: Option[Endpoint]): ServerMetadata = copy(deviceAuthorizationEndpoint = value)

  def withRevocationEndpoint(value: Option[Endpoint]): ServerMetadata = copy(revocationEndpoint = value)

  def withIntrospectionEndpoint(value: Option[Endpoint]): ServerMetadata = copy(introspectionEndpoint = value)

  def withUserInfoEndpoint(value: Option[Endpoint]): ServerMetadata = copy(userInfoEndpoint = value)

  def withJwksUri(value: Option[Endpoint]): ServerMetadata = copy(jwksUri = value)

  def withEndSessionEndpoint(value: Option[Endpoint]): ServerMetadata = copy(endSessionEndpoint = value)

  def withScopesSupported(value: Vector[String]): ServerMetadata = copy(scopesSupported = value)

  def withGrantTypesSupported(value: Vector[String]): ServerMetadata = copy(grantTypesSupported = value)

  def withResponseTypesSupported(value: Vector[String]): ServerMetadata = copy(responseTypesSupported = value)

  def withCodeChallengeMethodsSupported(value: Vector[String]): ServerMetadata = copy(codeChallengeMethodsSupported = value)

  def withTokenEndpointAuthMethodsSupported(value: Vector[String]): ServerMetadata = copy(tokenEndpointAuthMethodsSupported = value)

  def withIdTokenSigningAlgValuesSupported(value: Vector[String]): ServerMetadata = copy(idTokenSigningAlgValuesSupported = value)

  def withIssuerParameterSupported(value: Boolean): ServerMetadata = copy(issuerParameterSupported = value)

  def withRaw(value: Json): ServerMetadata = copy(raw = value)

  override def equals(other: Any): Boolean =
    other match
      case that: ServerMetadata => fields == that.fields
      case _                    => false

  override def hashCode: Int = fields.hashCode

  override def toString: String =
    s"ServerMetadata(issuer = ${issuer.value}, authorizationEndpoint = ${authorizationEndpoint.map(_.value)}, tokenEndpoint = ${tokenEndpoint.map(_.value)})"

  private def fields: Vector[Any] =
    Vector[Any](
      issuer,
      authorizationEndpoint,
      tokenEndpoint,
      deviceAuthorizationEndpoint,
      revocationEndpoint,
      introspectionEndpoint,
      userInfoEndpoint,
      jwksUri,
      endSessionEndpoint,
      scopesSupported,
      grantTypesSupported,
      responseTypesSupported,
      codeChallengeMethodsSupported,
      tokenEndpointAuthMethodsSupported,
      idTokenSigningAlgValuesSupported,
      issuerParameterSupported,
      raw,
    )

  private def copy(
      issuer: Issuer = issuer,
      authorizationEndpoint: Option[Endpoint] = authorizationEndpoint,
      tokenEndpoint: Option[Endpoint] = tokenEndpoint,
      deviceAuthorizationEndpoint: Option[Endpoint] = deviceAuthorizationEndpoint,
      revocationEndpoint: Option[Endpoint] = revocationEndpoint,
      introspectionEndpoint: Option[Endpoint] = introspectionEndpoint,
      userInfoEndpoint: Option[Endpoint] = userInfoEndpoint,
      jwksUri: Option[Endpoint] = jwksUri,
      endSessionEndpoint: Option[Endpoint] = endSessionEndpoint,
      scopesSupported: Vector[String] = scopesSupported,
      grantTypesSupported: Vector[String] = grantTypesSupported,
      responseTypesSupported: Vector[String] = responseTypesSupported,
      codeChallengeMethodsSupported: Vector[String] = codeChallengeMethodsSupported,
      tokenEndpointAuthMethodsSupported: Vector[String] = tokenEndpointAuthMethodsSupported,
      idTokenSigningAlgValuesSupported: Vector[String] = idTokenSigningAlgValuesSupported,
      issuerParameterSupported: Boolean = issuerParameterSupported,
      raw: Json = raw,
  ): ServerMetadata =
    new ServerMetadata(
      issuer = issuer,
      authorizationEndpoint = authorizationEndpoint,
      tokenEndpoint = tokenEndpoint,
      deviceAuthorizationEndpoint = deviceAuthorizationEndpoint,
      revocationEndpoint = revocationEndpoint,
      introspectionEndpoint = introspectionEndpoint,
      userInfoEndpoint = userInfoEndpoint,
      jwksUri = jwksUri,
      endSessionEndpoint = endSessionEndpoint,
      scopesSupported = scopesSupported,
      grantTypesSupported = grantTypesSupported,
      responseTypesSupported = responseTypesSupported,
      codeChallengeMethodsSupported = codeChallengeMethodsSupported,
      tokenEndpointAuthMethodsSupported = tokenEndpointAuthMethodsSupported,
      idTokenSigningAlgValuesSupported = idTokenSigningAlgValuesSupported,
      issuerParameterSupported = issuerParameterSupported,
      raw = raw,
    )

object ServerMetadata:
  private val DefaultGrants = Vector("authorization_code", "implicit")

  def apply(issuer: Issuer): ServerMetadata =
    new ServerMetadata(
      issuer = issuer,
      authorizationEndpoint = None,
      tokenEndpoint = None,
      deviceAuthorizationEndpoint = None,
      revocationEndpoint = None,
      introspectionEndpoint = None,
      userInfoEndpoint = None,
      jwksUri = None,
      endSessionEndpoint = None,
      scopesSupported = Vector.empty,
      grantTypesSupported = Vector.empty,
      responseTypesSupported = Vector.empty,
      codeChallengeMethodsSupported = Vector.empty,
      tokenEndpointAuthMethodsSupported = Vector.empty,
      idTokenSigningAlgValuesSupported = Vector.empty,
      issuerParameterSupported = false,
      raw = Json.empty,
    )

  def fromJson(json: Json): Either[OAuthError, ServerMetadata] =
    for
      issuer              <- Fields.required(json, "issuer").flatMap(Issuer.parse)
      authorization       <- Fields.endpoint(json, "authorization_endpoint")
      token               <- Fields.endpoint(json, "token_endpoint")
      deviceAuthorization <- Fields.endpoint(json, "device_authorization_endpoint")
      revocation          <- Fields.endpoint(json, "revocation_endpoint")
      introspection       <- Fields.endpoint(json, "introspection_endpoint")
      userInfo            <- Fields.endpoint(json, "userinfo_endpoint")
      jwks                <- Fields.endpoint(json, "jwks_uri")
      endSession          <- Fields.endpoint(json, "end_session_endpoint")
    yield new ServerMetadata(
      issuer = issuer,
      authorizationEndpoint = authorization,
      tokenEndpoint = token,
      deviceAuthorizationEndpoint = deviceAuthorization,
      revocationEndpoint = revocation,
      introspectionEndpoint = introspection,
      userInfoEndpoint = userInfo,
      jwksUri = jwks,
      endSessionEndpoint = endSession,
      scopesSupported = json.strings("scopes_supported"),
      grantTypesSupported = json.strings("grant_types_supported"),
      responseTypesSupported = json.strings("response_types_supported"),
      codeChallengeMethodsSupported = json.strings("code_challenge_methods_supported"),
      tokenEndpointAuthMethodsSupported = json.strings("token_endpoint_auth_methods_supported"),
      idTokenSigningAlgValuesSupported = json.strings("id_token_signing_alg_values_supported"),
      issuerParameterSupported = json.boolean("authorization_response_iss_parameter_supported").contains(true),
      raw = json,
    )
  end fromJson

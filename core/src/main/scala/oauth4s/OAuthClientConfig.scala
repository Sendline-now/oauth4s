package oauth4s

import oauth4s.json.Json
import oauth4s.internal.Parameters

final class OAuthClientConfig private (
    val clientId: ClientId,
    val authentication: ClientAuthentication,
    val endpoints: Endpoints,
    val issuer: Option[Issuer],
    val requiresIssuer: Boolean,
    val scope: Scope,
    val scopeSeparator: String,
    val authorizationParameters: Vector[(String, String)],
    val tokenParameters: Vector[(String, String)],
    val forwardedCallbackParameters: Vector[String],
    val tokenResponseAdapter: Json => Json,
    val userAgent: Option[String],
):
  def withIssuer(value: Issuer): OAuthClientConfig = copy(issuer = Some(value))

  def withRequiredIssuer(value: Issuer): OAuthClientConfig = copy(issuer = Some(value), requiresIssuer = true)

  def withoutIssuer: OAuthClientConfig = copy(issuer = None, requiresIssuer = false)

  def withScope(value: Scope): OAuthClientConfig = copy(scope = value)

  def withScopeSeparator(value: String): OAuthClientConfig =
    require(value.nonEmpty, "the scope separator must not be empty — RFC 6749 uses a space, and some providers a comma")
    copy(scopeSeparator = value)
  end withScopeSeparator

  def withAuthorizationParameter(name: String, values: String*): OAuthClientConfig =
    copy(authorizationParameters = Parameters.set(authorizationParameters, name, values, Parameters.Authorization))

  def withTokenParameter(name: String, values: String*): OAuthClientConfig =
    copy(tokenParameters = Parameters.set(tokenParameters, name, values, Parameters.Token))

  def forwardingCallbackParameter(name: String): OAuthClientConfig = copy(forwardedCallbackParameters = forwardedCallbackParameters :+ name)

  def adaptingTokenResponse(adapter: Json => Json): OAuthClientConfig = copy(tokenResponseAdapter = adapter)

  def withUserAgent(value: String): OAuthClientConfig = copy(userAgent = Some(value))

  override def toString: String =
    s"OAuthClientConfig(clientId = ${clientId.value}, authentication = ${authentication.method}, endpoints = $endpoints, scope = ${scope.render})"

  private def copy(
      issuer: Option[Issuer] = issuer,
      requiresIssuer: Boolean = requiresIssuer,
      scope: Scope = scope,
      scopeSeparator: String = scopeSeparator,
      authorizationParameters: Vector[(String, String)] = authorizationParameters,
      tokenParameters: Vector[(String, String)] = tokenParameters,
      forwardedCallbackParameters: Vector[String] = forwardedCallbackParameters,
      tokenResponseAdapter: Json => Json = tokenResponseAdapter,
      userAgent: Option[String] = userAgent,
  ): OAuthClientConfig =
    new OAuthClientConfig(
      clientId = clientId,
      authentication = authentication,
      endpoints = endpoints,
      issuer = issuer,
      requiresIssuer = requiresIssuer,
      scope = scope,
      scopeSeparator = scopeSeparator,
      authorizationParameters = authorizationParameters,
      tokenParameters = tokenParameters,
      forwardedCallbackParameters = forwardedCallbackParameters,
      tokenResponseAdapter = tokenResponseAdapter,
      userAgent = userAgent,
    )

object OAuthClientConfig:

  def apply(clientId: ClientId, authentication: ClientAuthentication, endpoints: Endpoints): OAuthClientConfig =
    new OAuthClientConfig(
      clientId = clientId,
      authentication = authentication,
      endpoints = endpoints,
      issuer = None,
      requiresIssuer = false,
      scope = Scope.empty,
      scopeSeparator = Scope.Separator,
      authorizationParameters = Vector.empty,
      tokenParameters = Vector.empty,
      forwardedCallbackParameters = Vector.empty,
      tokenResponseAdapter = json => json,
      userAgent = None,
    )

  def fromMetadata(metadata: ServerMetadata, clientId: ClientId, authentication: ClientAuthentication): Either[OAuthError, OAuthClientConfig] =
    Endpoints.fromMetadata(metadata).map { endpoints =>
      val config = apply(clientId, authentication, endpoints)

      if metadata.issuerParameterSupported
      then config.withRequiredIssuer(metadata.issuer)
      else config.withIssuer(metadata.issuer)
    }

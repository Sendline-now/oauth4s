package oauth4s.oidc.internal

import oauth4s.*
import oauth4s.json.{Json, JsonCodec}
import oauth4s.http.HttpClient
import oauth4s.internal.{Requests, Urls}
import oauth4s.oidc.{OidcClient, OidcConfig, OidcTokens, UserInfo}
import oauth4s.jwt.{Jwks, JwksSource, JwsAlgorithm, Jwt, JwtClaims, JwtError, JwtValidation, JwtVerifier}

private[oidc] final class OidcClientImpl[F[*]](
    val config: OidcConfig,
)(using F: Effect[F], http: HttpClient[F], codec: JsonCodec)
    extends OidcClient[F]:

  private val clientId = config.client.clientId.value

  val oauth: OAuthClient[F] = OAuthClient[F](config.client)

  val keys: JwksSource[F] =
    config.client.endpoints.jwks match
      case Some(endpoint) => JwksSource.remote[F](endpoint, config.keysLifetime, config.keysCooldown)
      case None           => OidcClientImpl.missingKeys[F]

  def authorize(redirectUri: RedirectUri, options: AuthorizationOptions): F[AuthorizationFlow] =
    oauth.authorize(redirectUri, options.withScope(OidcClient.OpenId ++ options.scope.orElse(config.client.scope)).withNonce)

  def complete(flow: AuthorizationFlow, callback: AuthorizationCallback): F[OidcTokens] =
    flow.nonce match
      case None        => Requests.fail(OAuthError.InvalidFlow("it has no nonce, so its ID token could not be told from an older one"))
      case Some(nonce) =>
        F.flatMap(oauth.complete(flow, callback)) { response =>
          response.idToken match
            case None        => Requests.fail(OAuthError.MissingField("id_token"))
            case Some(token) =>
              F.flatMap(verify(token, nonce)) { jwt =>
                F.flatMap(Effect.fromEither(accessTokenHash(jwt, response.accessToken).left.map(_.toThrowable))) { _ =>
                  F.map(Requests.lift(UserInfo.fromJson(jwt.claims.raw)))(OidcTokens(response, jwt, _))
                }
              }
        }
  end complete

  def verify(idToken: IdToken, nonce: Nonce): F[Jwt] = verified(idToken, _.withNonce(nonce.value))

  def verifyWithoutNonce(idToken: IdToken): F[Jwt] = verified(idToken, validation => validation)

  def userInfo(tokens: OidcTokens): F[UserInfo] = userInfo(tokens.response, tokens.subject)

  def userInfo(tokens: TokenResponse, subject: String): F[UserInfo] =
    config.client.endpoints.userInfo match
      case None           => Requests.fail(OAuthError.MissingEndpoint("userinfo"))
      case Some(endpoint) =>
        F.flatMap(Requests.lift(tokens.bearer)) { token =>
          F.flatMap(oauth.resource(endpoint, token)) { json =>
            Requests.lift(UserInfo.fromJson(json).filterOrElse(_.subject == subject, OAuthError.SubjectMismatch))
          }
        }

  def logoutUrl(idToken: Option[IdToken], redirectUri: Option[RedirectUri], state: Option[State]): Either[OAuthError, String] =
    config.client.endpoints.endSession.toRight(OAuthError.MissingEndpoint("end session")).map { endpoint =>
      val parameters =
        Vector("client_id" -> config.client.clientId.value) ++
          idToken.map(token => "id_token_hint" -> token.value) ++
          redirectUri.map(uri => "post_logout_redirect_uri" -> uri.value) ++
          state.map(value => "state" -> value.value)

      Urls.withQuery(endpoint.value, parameters)
    }

  private def verified(idToken: IdToken, adjust: JwtValidation => JwtValidation): F[Jwt] =
    F.flatMap(JwtVerifier.verify[F](idToken.value, keys, adjust(config.validation.withCheck(audiences).withCheck(authorizedParty)))) { jwt =>
      if jwt.header.tokenType.exists(_.toLowerCase.endsWith(JwtValidation.AccessTokenType))
      then F.raiseError(JwtError.UnexpectedType(Set("JWT"), jwt.header.tokenType).toThrowable)
      else F.pure(jwt)
    }

  private def audiences(claims: JwtClaims): Either[JwtError, Unit] =
    val strangers = claims.audience.filterNot(name => name == clientId || config.trustedAudiences(name))

    Either.cond(strangers.isEmpty, (), JwtError.InvalidClaim("aud", "it names audiences this client was not told to trust"))
  end audiences

  private def authorizedParty(claims: JwtClaims): Either[JwtError, Unit] =
    claims.claim("azp") match
      case Some(Json.Str(`clientId`))         => Right(())
      case Some(_)                            => Left(JwtError.InvalidClaim("azp", "the token was issued to another client"))
      case None if claims.audience.sizeIs > 1 => Left(JwtError.MissingClaim("azp"))
      case None                               => Right(())

  private def accessTokenHash(jwt: Jwt, token: AccessToken): Either[JwtError, Unit] =
    val expected = JwsAlgorithm.parse(jwt.header.algorithm).map(_.leftHash(token.value))

    jwt.claims.claim("at_hash") match
      case Some(received) if received.asString != expected => Left(JwtError.InvalidClaim("at_hash", "it does not match the access token it came with"))
      case _                                               => Right(())
  end accessTokenHash

private[oidc] object OidcClientImpl:

  private def missingKeys[F[*]](using F: Effect[F]): JwksSource[F] = new JwksSource[F]:
    def keys: F[Jwks]      = Requests.fail(OAuthError.MissingEndpoint("jwks"))
    def refreshed: F[Jwks] = Requests.fail(OAuthError.MissingEndpoint("jwks"))

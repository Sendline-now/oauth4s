package oauth4s.providers.internal

import oauth4s.*
import oauth4s.json.Json
import oauth4s.internal.Requests
import oauth4s.oidc.{Identity, OidcClient, UserInfo}
import oauth4s.providers.{Login, Provider, UserProfile}

private[providers] final class ProviderImpl[F[*]](
    val name: String,
    val oauth: OAuthClient[F],
    starting: (RedirectUri, AuthorizationOptions) => F[AuthorizationFlow],
    completing: (AuthorizationFlow, AuthorizationCallback) => F[Login],
    loading: (TokenResponse, Identity) => F[UserProfile],
)(using F: Effect[F])
    extends Provider[F]:

  def authorize(redirectUri: RedirectUri, options: AuthorizationOptions): F[AuthorizationFlow] =
    F.map(starting(redirectUri, options))(_.withAttribute(ProviderImpl.StartedBy, name))

  def login(flow: AuthorizationFlow, callback: AuthorizationCallback): F[Login] =
    if flow.attribute(ProviderImpl.StartedBy).exists(_ != name)
    then Requests.fail(OAuthError.InvalidFlow("it was started with another provider"))
    else F.flatMap(completing(flow, callback))(login => F.map(ProviderImpl.of(login.identity, login.profile))(_ => login))

  def profile(tokens: TokenResponse, identity: Identity): F[UserProfile] = F.flatMap(loading(tokens, identity))(ProviderImpl.of(identity, _))

private[providers] object ProviderImpl:
  private val StartedBy = "oauth4s.provider"
  private val Nothing   = AuthorizationCallback.fromParameters(Nil)

  def oauth[F[*]](name: String, client: OAuthClient[F], pkce: Boolean)(loading: TokenResponse => F[UserProfile])(using F: Effect[F]): Provider[F] =
    ProviderImpl(
      name = name,
      oauth = client,
      starting = (redirectUri, options) => client.authorize(redirectUri, if pkce then options else options.withoutPkce),
      completing = (flow, callback) =>
        F.flatMap(client.complete(flow, callback)) { tokens =>
          F.map(loading(tokens))(profile => Login(Identity(name, profile.id), tokens, profile))
        },
      loading = (tokens, _) => loading(tokens),
    )

  def oidc[F[*]](name: String, client: OidcClient[F], pkce: Boolean, issuer: Option[Issuer] = None)(
      read: (UserInfo, AuthorizationCallback) => Either[OAuthError, UserProfile]
  )(using
      F: Effect[F]
  ): Provider[F] =
    val hasUserInfo = client.config.client.endpoints.userInfo.isDefined

    def reloaded(tokens: TokenResponse, identity: Identity): F[UserInfo] =
      tokens.idToken match
        case _ if hasUserInfo => client.userInfo(tokens, identity.subject)
        case None             => Requests.fail(OAuthError.MissingField("id_token"))
        case Some(token)      => F.flatMap(client.verifyWithoutNonce(token))(jwt => Requests.lift(UserInfo.fromJson(jwt.claims.raw)))

    ProviderImpl(
      name = name,
      oauth = client.oauth,
      starting = (redirectUri, options) => client.authorize(redirectUri, if pkce then options else options.withoutPkce),
      completing = (flow, callback) =>
        F.flatMap(client.complete(flow, callback)) { tokens =>
          F.flatMap(if hasUserInfo then client.userInfo(tokens) else F.pure(tokens.user)) { info =>
            val identity = issuer.fold(tokens.identity)(known => Identity(known.value, tokens.subject))

            F.map(Requests.lift(read(info, callback)))(Login(identity, tokens.response, _))
          }
        },
      loading = (tokens, identity) => F.flatMap(reloaded(tokens, identity))(info => Requests.lift(read(info, Nothing))),
    )
  end oidc

  def fetched[F[*]](client: OAuthClient[F], endpoint: Endpoint, parameters: Seq[(String, String)])(read: Json => Either[OAuthError, UserProfile])(using
      F: Effect[F]
  ): TokenResponse => F[UserProfile] =
    tokens =>
      F.flatMap(Requests.lift(tokens.bearer)) { token =>
        F.flatMap(client.resource(endpoint, token, parameters))(json => Requests.lift(read(json)))
      }

  def required(json: Json, name: String): Either[OAuthError, String] =
    json.field(name) match
      case Some(Json.Str(value)) if value.nonEmpty => Right(value)
      case Some(Json.Num(value))                   => Right(value.bigDecimal.toPlainString)
      case _                                       => Left(OAuthError.MissingField(name))

  def joined(parts: Option[String]*): Option[String] = Some(parts.flatten.mkString(" ")).filter(_.nonEmpty)

  private def of[F[*]](identity: Identity, profile: UserProfile)(using Effect[F]): F[UserProfile] =
    Requests.lift(Either.cond(profile.id == identity.subject, profile, OAuthError.SubjectMismatch))

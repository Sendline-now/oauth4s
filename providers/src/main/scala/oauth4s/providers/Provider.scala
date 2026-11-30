package oauth4s.providers

import oauth4s.json.Json
import oauth4s.oidc.{OidcClient, UserInfo}
import oauth4s.providers.internal.ProviderImpl
import oauth4s.{AuthorizationCallback, AuthorizationFlow, AuthorizationOptions, Effect, Endpoint, OAuthClient, OAuthError, RedirectUri, TokenResponse}

final class UserProfile private[providers] (
    val provider: String,
    val id: String,
    val name: Option[String],
    val username: Option[String],
    val email: Option[String],
    val emailVerified: Option[Boolean],
    val picture: Option[String],
    val raw: Json,
):
  def withProvider(value: String): UserProfile = copy(provider = value)

  def withId(value: String): UserProfile = copy(id = value)

  def withName(value: Option[String]): UserProfile = copy(name = value)

  def withUsername(value: Option[String]): UserProfile = copy(username = value)

  def withEmail(value: Option[String]): UserProfile = copy(email = value)

  def withEmailVerified(value: Option[Boolean]): UserProfile = copy(emailVerified = value)

  def withPicture(value: Option[String]): UserProfile = copy(picture = value)

  def withRaw(value: Json): UserProfile = copy(raw = value)

  override def equals(other: Any): Boolean =
    other match
      case that: UserProfile => fields == that.fields
      case _                 => false

  override def hashCode: Int = fields.hashCode

  override def toString: String =
    s"UserProfile(provider = $provider, id = $id, name = $name, username = $username, email = $email, emailVerified = $emailVerified, picture = $picture)"

  private def fields: Vector[Any] = Vector[Any](provider, id, name, username, email, emailVerified, picture, raw)

  private def copy(
      provider: String = provider,
      id: String = id,
      name: Option[String] = name,
      username: Option[String] = username,
      email: Option[String] = email,
      emailVerified: Option[Boolean] = emailVerified,
      picture: Option[String] = picture,
      raw: Json = raw,
  ): UserProfile =
    new UserProfile(
      provider = provider,
      id = id,
      name = name,
      username = username,
      email = email,
      emailVerified = emailVerified,
      picture = picture,
      raw = raw,
    )

object UserProfile:

  def apply(provider: String, id: String, raw: Json): UserProfile =
    new UserProfile(
      provider = provider,
      id = id,
      name = None,
      username = None,
      email = None,
      emailVerified = None,
      picture = None,
      raw = raw,
    )

final case class Login(tokens: TokenResponse, profile: UserProfile)

trait Provider[F[*]]:
  def name: String
  def oauth: OAuthClient[F]

  def authorize(redirectUri: RedirectUri, options: AuthorizationOptions = AuthorizationOptions.default): F[AuthorizationFlow]

  def login(flow: AuthorizationFlow, callback: AuthorizationCallback): F[Login]

  def profile(tokens: TokenResponse): F[UserProfile]

object Provider:

  def oauth[F[*]](name: String, client: OAuthClient[F], profileEndpoint: Endpoint, parameters: Seq[(String, String)] = Nil)(
      profile: Json => Either[OAuthError, UserProfile]
  )(using Effect[F]): Provider[F] =
    ProviderImpl.oauth(name, client, pkce = true)(ProviderImpl.fetched(client, profileEndpoint, parameters)(profile))

  def oidc[F[*]](name: String, client: OidcClient[F])(using F: Effect[F]): Provider[F] =
    ProviderImpl.oidc(name, client, pkce = true)((tokens, _) => F.map(client.userInfo(tokens.accessToken))(profile(name, _)))

  def profile(name: String, info: UserInfo): UserProfile =
    new UserProfile(
      provider = name,
      id = info.subject.getOrElse(""),
      name = info.name,
      username = info.preferredUsername,
      email = info.email,
      emailVerified = info.emailVerified,
      picture = info.picture,
      raw = info.raw,
    )

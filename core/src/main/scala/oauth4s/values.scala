package oauth4s

import oauth4s.internal.{Secrets, Urls}

trait Secret extends Product:
  def value: String

  final override def toString: String = s"$productPrefix(***)"

final case class ClientSecret(value: String) extends Secret:
  require(value.nonEmpty, "a client secret must not be empty — a client without one authenticates as ClientAuthentication.Public")

object ClientSecret:
  def parse(value: String): Option[ClientSecret] = Option.when(value.nonEmpty)(ClientSecret(value))

final case class AccessToken(value: String) extends Secret

final case class RefreshToken(value: String) extends Secret

final case class IdToken(value: String) extends Secret

final case class AuthorizationCode(value: String) extends Secret

final case class DeviceCode(value: String) extends Secret

final case class State(value: String) extends Secret

object State:
  def generate[F[*]](using F: Effect[F]): F[State] = F.delay(State(Secrets.token(Secrets.StateBytes)))

final case class Nonce(value: String) extends Secret

object Nonce:
  def generate[F[*]](using F: Effect[F]): F[Nonce] = F.delay(Nonce(Secrets.token(Secrets.NonceBytes)))

opaque type ClientId = String

object ClientId:
  def apply(value: String): ClientId =
    require(value.nonEmpty, "a client id must not be empty")
    value

  def parse(value: String): Option[ClientId] = Option.when(value.nonEmpty)(value)

  extension (id: ClientId) inline def value: String = id

opaque type UserCode = String

object UserCode:
  def apply(value: String): UserCode = value

  extension (code: UserCode) inline def value: String = code

opaque type RedirectUri = String

object RedirectUri:
  def apply(value: String): RedirectUri = Urls.literal(parse(value))

  def parse(value: String): Either[OAuthError, RedirectUri] = Urls.redirect(value)

  extension (uri: RedirectUri) inline def value: String = uri

opaque type Endpoint = String

object Endpoint:
  def apply(value: String): Endpoint = Urls.literal(parse(value))

  def parse(value: String): Either[OAuthError, Endpoint] = Urls.secure(value)

  extension (endpoint: Endpoint) inline def value: String = endpoint

opaque type Issuer = String

object Issuer:
  def apply(value: String): Issuer = Urls.literal(parse(value))

  def parse(value: String): Either[OAuthError, Issuer] = Urls.issuer(value)

  extension (issuer: Issuer) inline def value: String = issuer

package oauth4s.oidc

import oauth4s.OAuthError
import oauth4s.internal.Fields
import oauth4s.json.{Json, JsonDecoder, JsonError}

final class UserInfo private (val subject: String, val raw: Json):
  def claim(name: String): Option[Json]                              = raw.field(name)
  def name: Option[String]                                           = raw.string("name")
  def givenName: Option[String]                                      = raw.string("given_name")
  def familyName: Option[String]                                     = raw.string("family_name")
  def preferredUsername: Option[String]                              = raw.string("preferred_username")
  def email: Option[String]                                          = raw.string("email")
  def emailVerified: Option[Boolean]                                 = Fields.flag(raw, "email_verified")
  def picture: Option[String]                                        = raw.string("picture")
  def locale: Option[String]                                         = raw.string("locale")
  def decode[A](using decoder: JsonDecoder[A]): Either[JsonError, A] = decoder.decode(raw)

  override def equals(other: Any): Boolean =
    other match
      case that: UserInfo => raw == that.raw
      case _              => false

  override def hashCode: Int = raw.hashCode

  override def toString: String = s"UserInfo(subject = $subject)"

object UserInfo:

  def fromJson(json: Json): Either[OAuthError, UserInfo] =
    Fields.required(json, "sub").map(subject => new UserInfo(subject, json))

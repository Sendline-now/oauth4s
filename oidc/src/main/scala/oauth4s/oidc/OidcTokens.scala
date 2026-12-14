package oauth4s.oidc

import oauth4s.jwt.Jwt
import oauth4s.TokenResponse

final class OidcTokens private[oidc] (val response: TokenResponse, val idToken: Jwt, val user: UserInfo):
  def subject: String = user.subject

  def identity: Identity = Identity(idToken.claims.issuer.getOrElse(""), subject)

  override def toString: String = s"OidcTokens($response, $user)"

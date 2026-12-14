package oauth4s.internal

import oauth4s.OAuthError

private[oauth4s] object Parameters:
  type Parameters = Vector[(String, String)]

  val Credentials: Set[String]   = Set("client_id", "client_secret")
  val Authorization: Set[String] = Set("response_type", "client_id", "redirect_uri", "state", "scope", "nonce", "code_challenge", "code_challenge_method")
  val Token: Set[String]         = Credentials ++ Set("grant_type", "code", "redirect_uri", "code_verifier", "refresh_token", "device_code")

  def set(parameters: Parameters, name: String, values: Seq[String], reserved: Set[String]): Parameters =
    require(!reserved(name), s"'$name' is set by the client itself and cannot be given as an extra parameter")
    parameters.filterNot(_._1 == name) ++ values.map(name -> _)
  end set

  def overridden(defaults: Parameters, chosen: Parameters): Parameters =
    val names = chosen.iterator.map(_._1).toSet

    defaults.filterNot((name, _) => names(name)) ++ chosen

  def free(parameters: Seq[(String, String)], reserved: Set[String]): Either[OAuthError, Parameters] =
    parameters.collectFirst { case (name, _) if reserved(name) => name }.map(OAuthError.ReservedParameter(_)).toLeft(parameters.toVector)

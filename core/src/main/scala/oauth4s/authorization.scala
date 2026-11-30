package oauth4s

import oauth4s.internal.Urls

final class AuthorizationOptions private (
    val scope: Scope,
    val pkce: Option[PkceMethod],
    val nonce: Boolean,
    val parameters: Vector[(String, String)],
):
  def withScope(value: Scope): AuthorizationOptions = copy(scope = value)

  def withPkce(method: PkceMethod): AuthorizationOptions = copy(pkce = Some(method))

  def withoutPkce: AuthorizationOptions = copy(pkce = None)

  def withNonce: AuthorizationOptions = copy(nonce = true)

  def withParameter(name: String, value: String): AuthorizationOptions = copy(parameters = parameters :+ (name -> value))

  def withPrompt(value: String): AuthorizationOptions = withParameter("prompt", value)

  def withLoginHint(value: String): AuthorizationOptions = withParameter("login_hint", value)

  private def copy(
      scope: Scope = scope,
      pkce: Option[PkceMethod] = pkce,
      nonce: Boolean = nonce,
      parameters: Vector[(String, String)] = parameters,
  ): AuthorizationOptions =
    new AuthorizationOptions(
      scope = scope,
      pkce = pkce,
      nonce = nonce,
      parameters = parameters,
    )

object AuthorizationOptions:
  val default: AuthorizationOptions =
    new AuthorizationOptions(
      scope = Scope.empty,
      pkce = Some(PkceMethod.S256),
      nonce = false,
      parameters = Vector.empty,
    )

  def scoped(tokens: String*): AuthorizationOptions = default.withScope(Scope.of(tokens*))

final class AuthorizationFlow private (
    val url: String,
    val state: State,
    val redirectUri: RedirectUri,
    val verifier: Option[CodeVerifier],
    val nonce: Option[Nonce],
):
  def withUrl(value: String): AuthorizationFlow = copy(url = value)

  def withState(value: State): AuthorizationFlow = copy(state = value)

  def withRedirectUri(value: RedirectUri): AuthorizationFlow = copy(redirectUri = value)

  def withVerifier(value: Option[CodeVerifier]): AuthorizationFlow = copy(verifier = value)

  def withNonce(value: Option[Nonce]): AuthorizationFlow = copy(nonce = value)

  def toFields: Map[String, String] =
    Map(
      AuthorizationFlow.UrlField         -> url,
      AuthorizationFlow.StateField       -> state.value,
      AuthorizationFlow.RedirectUriField -> redirectUri.value,
    ) ++ verifier.map(AuthorizationFlow.VerifierField -> _.value) ++ nonce.map(AuthorizationFlow.NonceField -> _.value)

  override def equals(other: Any): Boolean =
    other match
      case that: AuthorizationFlow => fields == that.fields
      case _                       => false

  override def hashCode: Int = fields.hashCode

  override def toString: String = s"AuthorizationFlow(url = $url, redirectUri = ${redirectUri.value}, pkce = ${verifier.isDefined}, nonce = ${nonce.isDefined})"

  private def fields: Vector[Any] = Vector[Any](url, state, redirectUri, verifier, nonce)

  private def copy(
      url: String = url,
      state: State = state,
      redirectUri: RedirectUri = redirectUri,
      verifier: Option[CodeVerifier] = verifier,
      nonce: Option[Nonce] = nonce,
  ): AuthorizationFlow =
    new AuthorizationFlow(
      url = url,
      state = state,
      redirectUri = redirectUri,
      verifier = verifier,
      nonce = nonce,
    )

object AuthorizationFlow:
  private val UrlField         = "url"
  private val StateField       = "state"
  private val RedirectUriField = "redirect_uri"
  private val VerifierField    = "code_verifier"
  private val NonceField       = "nonce"

  def apply(url: String, state: State, redirectUri: RedirectUri): AuthorizationFlow =
    new AuthorizationFlow(
      url = url,
      state = state,
      redirectUri = redirectUri,
      verifier = None,
      nonce = None,
    )

  def fromFields(fields: Map[String, String]): Either[OAuthError, AuthorizationFlow] =
    def required(name: String): Either[OAuthError, String] = fields.get(name).filter(_.nonEmpty).toRight(OAuthError.MissingField(name))
    def optional(name: String): Option[String]             = fields.get(name).filter(_.nonEmpty)

    for
      url         <- required(UrlField)
      state       <- required(StateField)
      redirectUri <- required(RedirectUriField)
      verifier    <- optional(VerifierField).map(CodeVerifier.parse(_).map(Some(_))).getOrElse(Right(None))
    yield new AuthorizationFlow(url, State(state), RedirectUri(redirectUri), verifier, optional(NonceField).map(Nonce(_)))
  end fromFields

opaque type AuthorizationCallback = Vector[(String, String)]

object AuthorizationCallback:
  def fromUrl(url: String): AuthorizationCallback = Urls.queryOf(url)

  def fromForm(body: String): AuthorizationCallback = Urls.form(body)

  def fromParameters(parameters: Iterable[(String, String)]): AuthorizationCallback = parameters.toVector

  extension (callback: AuthorizationCallback)
    inline def parameters: Vector[(String, String)] = callback
    def parameter(name: String): Option[String]     = callback.collectFirst { case (key, value) if key == name => value }
    def code: Option[AuthorizationCode]             = callback.parameter("code").filter(_.nonEmpty).map(AuthorizationCode(_))
    def state: Option[State]                        = callback.parameter("state").filter(_.nonEmpty).map(State(_))
    def issuer: Option[String]                      = callback.parameter("iss").filter(_.nonEmpty)

    def error: Option[OAuthError] =
      callback.parameter("error").map(code => OAuthError.Rejected(ErrorCode.parse(code), callback.parameter("error_description"), callback.parameter("error_uri")))

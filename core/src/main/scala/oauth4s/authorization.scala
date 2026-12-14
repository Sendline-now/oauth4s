package oauth4s

import oauth4s.internal.{Parameters, Printable, Urls}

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

  def withParameter(name: String, values: String*): AuthorizationOptions =
    copy(parameters = Parameters.set(parameters, name, values, Parameters.Authorization))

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
    val attributes: Map[String, String],
):
  def attribute(name: String): Option[String] = attributes.get(name)

  def withUrl(value: String): AuthorizationFlow = copy(url = value)

  def withState(value: State): AuthorizationFlow = copy(state = value)

  def withRedirectUri(value: RedirectUri): AuthorizationFlow = copy(redirectUri = value)

  def withVerifier(value: Option[CodeVerifier]): AuthorizationFlow = copy(verifier = value)

  def withNonce(value: Option[Nonce]): AuthorizationFlow = copy(nonce = value)

  def withAttribute(name: String, value: String): AuthorizationFlow = copy(attributes = attributes.updated(name, value))

  def toFields: Map[String, String] =
    Map(
      AuthorizationFlow.UrlField         -> url,
      AuthorizationFlow.StateField       -> state.value,
      AuthorizationFlow.RedirectUriField -> redirectUri.value,
    ) ++
      verifier.map(AuthorizationFlow.VerifierField -> _.value) ++
      nonce.map(AuthorizationFlow.NonceField -> _.value) ++
      attributes.map((name, value) => s"${AuthorizationFlow.AttributePrefix}$name" -> value)

  override def equals(other: Any): Boolean =
    other match
      case that: AuthorizationFlow => fields == that.fields
      case _                       => false

  override def hashCode: Int = fields.hashCode

  override def toString: String =
    s"AuthorizationFlow(url = ${Printable.url(url)}, redirectUri = ${Printable.url(redirectUri.value)}, pkce = ${verifier.isDefined}, nonce = ${nonce.isDefined})"

  private def fields: Vector[Any] = Vector[Any](url, state, redirectUri, verifier, nonce, attributes)

  private def copy(
      url: String = url,
      state: State = state,
      redirectUri: RedirectUri = redirectUri,
      verifier: Option[CodeVerifier] = verifier,
      nonce: Option[Nonce] = nonce,
      attributes: Map[String, String] = attributes,
  ): AuthorizationFlow =
    new AuthorizationFlow(
      url = url,
      state = state,
      redirectUri = redirectUri,
      verifier = verifier,
      nonce = nonce,
      attributes = attributes,
    )

object AuthorizationFlow:
  private val UrlField         = "url"
  private val StateField       = "state"
  private val RedirectUriField = "redirect_uri"
  private val VerifierField    = "code_verifier"
  private val NonceField       = "nonce"
  private val AttributePrefix  = "attribute."

  def apply(url: String, state: State, redirectUri: RedirectUri): AuthorizationFlow =
    new AuthorizationFlow(
      url = url,
      state = state,
      redirectUri = redirectUri,
      verifier = None,
      nonce = None,
      attributes = Map.empty,
    )

  def fromFields(fields: Map[String, String]): Either[OAuthError, AuthorizationFlow] =
    def optional(name: String): Option[String]             = fields.get(name).filter(_.nonEmpty)
    def required(name: String): Either[OAuthError, String] = optional(name).toRight(OAuthError.MissingField(name))

    for
      url         <- required(UrlField)
      state       <- required(StateField)
      redirectUri <- required(RedirectUriField).flatMap(RedirectUri.parse)
      verifier    <- optional(VerifierField).map(CodeVerifier.parse(_).map(Some(_))).getOrElse(Right(None))
    yield new AuthorizationFlow(
      url = url,
      state = State(state),
      redirectUri = redirectUri,
      verifier = verifier,
      nonce = optional(NonceField).map(Nonce(_)),
      attributes = fields.collect { case (name, value) if name.startsWith(AttributePrefix) => name.stripPrefix(AttributePrefix) -> value },
    )
  end fromFields

final class AuthorizationCallback private (val parameters: Vector[(String, String)], undecodable: Vector[String]):
  def parameter(name: String): Option[String] = parameters.collectFirst { case (key, value) if key == name => value }

  def code: Option[AuthorizationCode] = parameter("code").filter(_.nonEmpty).map(AuthorizationCode(_))

  def state: Option[State] = parameter("state").filter(_.nonEmpty).map(State(_))

  def issuer: Option[String] = parameter("iss").filter(_.nonEmpty)

  def error: Option[OAuthError] =
    parameter("error").map(code => OAuthError.Rejected(ErrorCode.parse(code), parameter("error_description"), parameter("error_uri")))

  def validated: Either[OAuthError, AuthorizationCallback] =
    val broken   = AuthorizationCallback.Single.find(undecodable.contains)
    val repeated = AuthorizationCallback.Single.find(name => parameters.count(_._1 == name) > 1)

    if broken.isDefined
    then Left(OAuthError.MalformedCallback(s"'${broken.mkString}' is not valid percent-encoding"))
    else if repeated.isDefined
    then Left(OAuthError.MalformedCallback(s"'${repeated.mkString}' appears more than once"))
    else if code.isDefined && error.isDefined
    then Left(OAuthError.MalformedCallback("it carries both a code and an error"))
    else Right(this)
  end validated

  override def equals(other: Any): Boolean =
    other match
      case that: AuthorizationCallback => parameters == that.parameters
      case _                           => false

  override def hashCode: Int = parameters.hashCode

  override def toString: String = s"AuthorizationCallback(${parameters.map((name, _) => Printable.of(name)).mkString(", ")})"

object AuthorizationCallback:
  private val Single = List("state", "code", "iss", "error")

  def fromUrl(url: String): AuthorizationCallback = from(Urls.queryOf(url))

  def fromForm(body: String): AuthorizationCallback = from(Urls.form(body))

  def fromParameters(parameters: Iterable[(String, String)]): AuthorizationCallback = new AuthorizationCallback(parameters.toVector, Vector.empty)

  private def from(form: Urls.Form): AuthorizationCallback = new AuthorizationCallback(form.parameters, form.undecodable)

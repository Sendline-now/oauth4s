package oauth4s

import oauth4s.internal.Printable

enum ErrorCode(val value: String):
  case InvalidRequest          extends ErrorCode("invalid_request")
  case InvalidClient           extends ErrorCode("invalid_client")
  case InvalidGrant            extends ErrorCode("invalid_grant")
  case UnauthorizedClient      extends ErrorCode("unauthorized_client")
  case UnsupportedGrantType    extends ErrorCode("unsupported_grant_type")
  case UnsupportedResponseType extends ErrorCode("unsupported_response_type")
  case UnsupportedTokenType    extends ErrorCode("unsupported_token_type")
  case InvalidScope            extends ErrorCode("invalid_scope")
  case InvalidTarget           extends ErrorCode("invalid_target")
  case InvalidToken            extends ErrorCode("invalid_token")
  case InsufficientScope       extends ErrorCode("insufficient_scope")
  case AccessDenied            extends ErrorCode("access_denied")
  case ServerError             extends ErrorCode("server_error")
  case TemporarilyUnavailable  extends ErrorCode("temporarily_unavailable")
  case AuthorizationPending    extends ErrorCode("authorization_pending")
  case SlowDown                extends ErrorCode("slow_down")
  case ExpiredToken            extends ErrorCode("expired_token")
  case InteractionRequired     extends ErrorCode("interaction_required")
  case LoginRequired           extends ErrorCode("login_required")
  case ConsentRequired         extends ErrorCode("consent_required")
  case AccountSelection        extends ErrorCode("account_selection_required")
  case Other(raw: String)      extends ErrorCode(raw)

object ErrorCode:
  private val registered: Map[String, ErrorCode] =
    List(
      InvalidRequest,
      InvalidClient,
      InvalidGrant,
      UnauthorizedClient,
      UnsupportedGrantType,
      UnsupportedResponseType,
      UnsupportedTokenType,
      InvalidScope,
      InvalidTarget,
      InvalidToken,
      InsufficientScope,
      AccessDenied,
      ServerError,
      TemporarilyUnavailable,
      AuthorizationPending,
      SlowDown,
      ExpiredToken,
      InteractionRequired,
      LoginRequired,
      ConsentRequired,
      AccountSelection,
    ).map(code => code.value -> code).toMap

  def parse(raw: String): ErrorCode = registered.getOrElse(raw, Other(raw))

trait OAuth4sError:
  def message: String
  def toThrowable: OAuth4sException

enum OAuthError extends OAuth4sError:
  case Rejected(code: ErrorCode, description: Option[String], uri: Option[String])
  case UnexpectedStatus(status: Int, body: String)
  case MalformedResponse(reason: String)
  case MalformedCallback(reason: String)
  case MissingField(name: String)
  case MissingEndpoint(name: String)
  case ReservedParameter(name: String)
  case StateMismatch
  case IssuerMismatch(expected: Issuer, received: Option[String])
  case SubjectMismatch
  case TokenExpired
  case UnsupportedTokenType(tokenType: TokenType)
  case InvalidFlow(reason: String)
  case InvalidUrl(url: String, reason: String)
  case InvalidCodeVerifier(reason: String)
  case Transport(cause: Throwable)

  def message: String =
    this match
      case Rejected(code, _, _)               => s"the server answered ${Printable.of(code.value)}"
      case UnexpectedStatus(status, _)        => s"the server answered HTTP $status"
      case MalformedResponse(reason)          => s"the response is malformed: $reason"
      case MalformedCallback(reason)          => s"the callback is malformed: $reason"
      case MissingField(name)                 => s"'$name' is missing"
      case MissingEndpoint(name)              => s"this client has no $name endpoint; give it one in Endpoints, or build the client from the server's metadata"
      case ReservedParameter(name)            => s"'$name' is set by the client itself and cannot be given as an extra parameter"
      case StateMismatch                      => "the callback does not carry the state this flow was started with"
      case IssuerMismatch(expected, received) =>
        s"the server answers as ${received.fold("no issuer")(issuer => s"issuer '${Printable.url(issuer)}'")} but '${expected.value}' was asked"
      case SubjectMismatch                    => "the profile belongs to another user than the one who signed in"
      case TokenExpired                       => "the access token has run out and there is no refresh token to renew it with"
      case UnsupportedTokenType(tokenType)    => s"the access token is of type '${Printable.of(tokenType.value)}' and cannot be sent as a bearer token"
      case InvalidFlow(reason)                => s"the stored flow cannot be used: $reason"
      case InvalidUrl(url, reason)            => s"'${Printable.url(url)}' cannot be used: $reason"
      case InvalidCodeVerifier(reason)        => s"the PKCE code verifier is invalid: $reason"
      case Transport(cause)                   => s"the request did not complete: ${cause.getClass.getName}"

  def details: String =
    this match
      case Rejected(_, Some(description), _)            => s"$message: ${Printable.of(description)}"
      case UnexpectedStatus(_, body) if body.nonEmpty   => s"$message: ${Printable.of(body)}"
      case Transport(cause) if cause.getMessage != null => s"$message: ${Printable.of(cause.getMessage)}"
      case _                                            => message

  def isPending: Boolean =
    this match
      case Rejected(ErrorCode.AuthorizationPending | ErrorCode.SlowDown, _, _) => true
      case _                                                                   => false

  def toThrowable: OAuthException = OAuthException(this)

  override def toString: String = message

object OAuthError:
  def rejected(code: ErrorCode, description: String): OAuthError = Rejected(code, Some(description), None)

abstract class OAuth4sException(message: String, cause: Throwable) extends RuntimeException(message, cause):
  def error: OAuth4sError

final class OAuthException(val error: OAuthError) extends OAuth4sException(
      error.message,
      error match
        case OAuthError.Transport(cause) => cause
        case _                           => null,
    )

# Errors

[← back to the README](../README.md) · [all guides](README.md)

A failure is a value you match on, not a status code or a string:

```scala
def renewed(client: OAuthClient[IO], token: RefreshToken): IO[Option[TokenResponse]] =
  client.refresh(token).map(Option(_)).recoverWith { case failure: OAuthException =>
    failure.error match
      case OAuthError.Rejected(ErrorCode.InvalidGrant, _, _) => IO.none              // revoked or expired: sign in again
      case OAuthError.Transport(cause)                       => IO.raiseError(cause) // the network: safe to try again
      case _                                                 => IO.raiseError(failure)
  }
```

* [Two families, one parent](#two-families-one-parent)
* [The cases](#the-cases)
* [Error codes](#error-codes)
* [What is safe to log](#what-is-safe-to-log)

## Two families, one parent

Every failure the library raises in `F` is an `OAuth4sException`, whose `error` has a `message`. There are two. An
`OAuthException` carries an `OAuthError`: the server refused, answered something unreadable or could not be reached. A
`JwtException` carries a `JwtError`: an ID token or a JWT did not verify.

`Provider.login` and `OidcClient.complete` raise either, so a sign-in endpoint catches the parent. Catching only
`OAuthException` there would turn a forged ID token into a 500:

```scala
def signedIn(oidc: OidcClient[IO], flow: AuthorizationFlow, callback: AuthorizationCallback): IO[Either[String, OidcTokens]] =
  oidc.complete(flow, callback).attempt.map {
    case Right(tokens)                   => Right(tokens)
    case Left(refusal: OAuth4sException) => Left(refusal.error.message) // an OAuthError or a JwtError: both have a message
    case Left(_)                         => Left("something else went wrong")
  }

def logged(failure: OAuthError): String =
  failure.details // the message with what the server wrote: for a log you trust, never for the user
```

## The cases

| `OAuthError` | When |
| --- | --- |
| `Rejected(code, description, uri)` | the server answered with an error document, or the callback carried one |
| `UnexpectedStatus(status, body)` | a status that is not `2xx` with a body that is not an error document |
| `MalformedResponse(reason)` | a `2xx` that is not JSON, or has a field of the wrong shape |
| `MissingField(name)` | a response without something the protocol requires, such as `access_token`, or stored fields given to `AuthorizationFlow.fromFields` without `state` |
| `MissingEndpoint(name)` | the client was asked for something its configuration has no endpoint for |
| `MalformedCallback(reason)` | the callback has a parameter twice, one that cannot be decoded, or a code and an error |
| `ReservedParameter(name)` | a call was given a parameter the client sets itself |
| `StateMismatch` | the callback is not this flow's |
| `IssuerMismatch(expected, received)` | the callback or the discovery document speaks for another issuer |
| `SubjectMismatch` | the profile is about another user than the one who signed in |
| `TokenExpired` | a `TokenSource` holds a token that has run out and has no refresh token |
| `UnsupportedTokenType(tokenType)` | the server issued a token that is not a bearer token, and it was about to be sent as one |
| `InvalidFlow(reason)` | a stored flow was changed, is too old, has no nonce, or belongs to another provider |
| `InvalidUrl(url, reason)` | an endpoint in a discovery document cannot be used |
| `InvalidCodeVerifier(reason)` | `CodeVerifier.parse` or `AuthorizationFlow.fromFields` was given something RFC 7636 does not allow |
| `Transport(cause)` | the HTTP client threw; `getCause` of the exception is that cause |

`JwtError` has a case per check. [What `complete` verifies](openid-connect.md#what-complete-verifies) lists them next to
the check that raises them. Both enums grow, so match with a default case.

## Error codes

`ErrorCode` has the codes of RFC 6749, the device grant and OpenID Connect — `InvalidGrant`, `InvalidClient`,
`AccessDenied`, `AuthorizationPending`, `SlowDown`, `ExpiredToken`, `LoginRequired`, `ConsentRequired` and the rest —
and `Other(raw)` for one a provider made up. An error document is read whatever its status: VK ID sends errors with
HTTP 200, Facebook nests the error in an object, Instagram names the fields differently, and all three are `Rejected`.

## What is safe to log

`message` is safe to log and to show: it names the code or the status, and never repeats the server's description, the
body, the `state` or a claim. `OAuthError.details` adds what the server wrote, with control characters removed, and the
fields of the case have it untouched.

Nothing in the library prints a secret. `toString` of a token, a code, a `ClientSecret`, a `State`, a flow, a callback, a
request, a response, a `Jwt` and a profile leaves the sensitive part out; `value` is how to ask for it. The library logs
nothing. What it cannot cover is a transport that logs by itself: Instagram's token exchange carries the secret in the
query, so keep URL logging off in the HTTP client.

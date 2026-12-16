# Other grants and fresh tokens

[← back to the README](../README.md) · [all guides](README.md)

Everything that does not need a browser of yours. If you want a token that is always valid, go straight to
[a token that stays fresh](#a-token-that-stays-fresh).

```scala
val machine: IO[TokenResponse]   = client.clientCredentials(Scope.of("read")) // RFC 6749 §4.4
val renewed: IO[TokenResponse]   = client.refresh(refreshToken)               // RFC 6749 §6
val revoked: IO[Unit]            = client.revokeRefreshToken(refreshToken)    // RFC 7009
val inspected: IO[Introspection] = client.introspect(accessToken)             // RFC 7662

val exchanged: IO[TokenResponse] = // RFC 8693, or any grant the client has no method for
  client.requestToken(
    GrantType.TokenExchange,
    Seq("subject_token" -> accessToken.value, "subject_token_type" -> "urn:ietf:params:oauth:token-type:access_token"),
  )

val onDevice: IO[TokenResponse] =
  for
    device <- client.deviceAuthorization(Scope.of("read")) // RFC 8628
    _      <- IO.println(s"enter ${device.userCode.value} at ${device.verificationUri}")
    token  <- client.awaitDevice(device)                   // polls at the server's interval, backs off on slow_down
  yield token
```

* [The device flow](#the-device-flow)
* [Revocation and introspection](#revocation-and-introspection)
* [A token that stays fresh](#a-token-that-stays-fresh)

## The device flow

`awaitDevice` returns when the user has approved the device, fails with the server's error when they have refused, and
fails with `expired_token` when the device code has run out — it never waits past `expiresIn`, and never sends a
request after it.

## Revocation and introspection

Revocation succeeds on any `2xx`, including for a token the server no longer knows, as RFC 7009 asks.
`revokeAccessToken` is the other half. Introspection reads `active`, `scope`, `client_id`, `username`, `sub`, `aud`,
`iss`, `exp`, `iat`, `nbf`, `jti`, and keeps the document in `raw`.

## A token that stays fresh

A service that calls another service does not want a grant, it wants a token that is always valid:

```scala
val service: TokenSource[IO] = TokenSource.clientCredentials(client, Scope.of("read"))
val user: TokenSource[IO]    = TokenSource.persisted(client, stored)(save) // every renewed token goes through save first

def call[A](request: AccessToken => IO[A]): IO[A] =
  service.accessToken.flatMap(request) // asks once, then serves from memory until a minute before the expiry

def refused(token: AccessToken): IO[Unit] =
  service.invalidate(token) // the resource server answered 401 to it: the next call asks for another

def active(token: AccessToken): IO[Boolean] =
  client.introspect(token).map(answer => answer.active && answer.scope.exists(_.contains("read")))
```

`TokenSource.persisted` starts from a token you already have — a user's, loaded from your database — and uses its
refresh token. When the server answers without a new refresh token, the old one is kept; when it rotates, the new one
replaces it. `save` finishes before anyone receives the renewed token; `TokenSource.refreshing` is the same without it.

- **One request for everyone.** Callers that find the token expired at the same moment wait for one renewal, and the
  renewal goes on when the caller who started it is cancelled. This holds for one `TokenSource`: share it, and let two
  processes that renew the same refresh token agree on who does.
- **Renewal is early, expiry is not.** A token is renewed a minute before it expires, or after four fifths of its life
  when it is short. When the early renewal fails, the token still held is served until it really expires. A token that
  cannot be renewed is served to its end and then fails with `OAuthError.TokenExpired`.
- **`invalidate` names the token that was refused**, so a late `401` does not throw away the token that replaced it.

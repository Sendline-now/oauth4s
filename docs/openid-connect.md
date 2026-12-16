# OpenID Connect

[← back to the README](../README.md) · [all guides](README.md)

`oauth4s-oidc` is the [authorization code flow](authorization-code.md) plus what makes a token an identity: a verified ID
token, the user's profile and logout.

```scala
val discovered: IO[OidcClient[IO]] =
  OidcClient.discover[IO](Issuer("https://auth.example.com"), ClientId("client-1"), ClientAuthentication.Public)

def start(oidc: OidcClient[IO]): IO[AuthorizationFlow] =
  oidc.authorize(redirect, AuthorizationOptions.scoped("email")) // openid and a nonce are added for you

def finish(oidc: OidcClient[IO], flow: AuthorizationFlow, requestUrl: String): IO[(Identity, Option[String], UserInfo)] =
  for
    tokens <- oidc.complete(flow, AuthorizationCallback.fromUrl(requestUrl)) // exchanges the code, then verifies the ID token
    info   <- oidc.userInfo(tokens)                                          // refused when it is about anyone else
  yield (tokens.identity, tokens.user.email, info)
```

`OidcTokens` is the token response and the verified ID token. `tokens.identity` is the issuer and the subject, the pair
that names a user. `tokens.user` reads the claims as the standard ones — `subject`, `name`, `givenName`, `familyName`,
`preferredUsername`, `email`, `emailVerified`, `picture`, `locale` — and `UserInfo` reads the same from the UserInfo
endpoint. `userInfo(tokens)` fails with `OAuthError.SubjectMismatch` when the endpoint answers about someone else; for
tokens loaded from storage, `userInfo(tokens, subject)` takes the subject you stored.

* [What `complete` verifies](#what-complete-verifies)
* [The provider's keys](#the-providers-keys)
* [Verifying alone, and signing out](#verifying-alone-and-signing-out)
* [Without discovery](#without-discovery)

## What `complete` verifies

After everything the OAuth client checks, and before it returns:

| Check | Failure |
| --- | --- |
| the response has an `id_token` | `OAuthError.MissingField("id_token")` |
| `alg` is on the allow-list: what the provider's metadata announces, asymmetric only, unless you say otherwise | `JwtError.AlgorithmNotAllowed`, `UnsupportedAlgorithm` |
| the token is not an access token, by its `typ` | `JwtError.UnexpectedType` |
| `iss`, `sub`, `aud`, `exp` and `iat` are there and have the right type | `JwtError.MissingClaim`, `InvalidClaim` |
| no `crit` header | `JwtError.UnsupportedCritical` |
| the signature verifies with a key of the provider | `JwtError.InvalidSignature`, `UnknownKey` |
| `exp` is in the future and `nbf` in the past, with a minute of leeway | `JwtError.Expired`, `NotYetValid`, `MissingClaim("exp")` |
| `iss` is the issuer | `JwtError.IssuerMismatch` |
| `aud` contains the client id, and nobody else unless `trustingAudiences` names them | `JwtError.AudienceMismatch`, `InvalidClaim("aud", …)` |
| `azp`, when present, is the client id; it must be present when there are several audiences | `JwtError.InvalidClaim("azp", …)`, `MissingClaim("azp")` |
| `nonce` is the flow's | `JwtError.NonceMismatch` |
| `at_hash`, when present, matches the access token | `JwtError.InvalidClaim("at_hash", …)` |

A failed check fails the effect with a `JwtException`. A flow that lost its nonce on the way through storage is refused
as `OAuthError.InvalidFlow` before the code is sent.

## The provider's keys

The key set is fetched from `jwks_uri` the first time a token is verified and kept for an hour. A token that names a
key id the set does not have triggers a refetch — that is how a rotation is picked up — but not within a minute of the
last one, so tokens with invented key ids cannot be turned into requests to the provider. Tokens that arrive together
share one request, and after a failed one the source waits five seconds before it asks again.

## Verifying alone, and signing out

```scala
def verified(oidc: OidcClient[IO], idToken: IdToken, nonce: Nonce): IO[Jwt] =
  oidc.verify(idToken, nonce) // every check of complete but at_hash: there is no access token to compare

def unbound(oidc: OidcClient[IO], idToken: IdToken): IO[Jwt] =
  oidc.verifyWithoutNonce(idToken) // when no nonce was asked for: the caller answers for replays

def signOut(oidc: OidcClient[IO], idToken: IdToken): Either[OAuthError, String] =
  oidc.logoutUrl(Some(idToken), Some(RedirectUri("https://app.example.com/bye"))) // where to send the browser
```

## Without discovery

```scala
def byHand(client: OAuthClientConfig): OidcConfig =
  OidcConfig(client, Issuer("https://auth.example.com"))
    .withKeysLifetime(6.hours)   // how long the provider's keys are kept
    .withKeysCooldown(5.minutes) // how often an unknown key id may cause a refetch
    .withValidation(_.withLeeway(30.seconds).withAlgorithms(JwsAlgorithm.ES256))
    .trustingAudiences("https://api.example.com") // an ID token that names anyone else besides this client is refused
```

The client's endpoints must include the key set (`Endpoints.withJwks`). The leeway is the clock skew an expiry is
forgiven, a minute by default; `withValidation` reaches everything else a [`JwtValidation`](jwt.md) has.

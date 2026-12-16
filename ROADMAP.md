# Roadmap

[← back to the README](README.md)

What is planned, in the order it matters. Nothing here is a promise about a version.

## Known gaps

- **A `TokenSource` is coordinated within one process.** Two instances of a service that renew the same rotating refresh
  token need a lock of their own around it, in the database that holds the token.
- **sttp's timeout ends with the response headers.** See [HTTP clients](docs/http-clients.md#what-every-client-keeps-to).
- **VK ID's `id_token` is not verified.** It is not an OpenID Connect token, and its key is published in prose. VK ID is
  used as OAuth 2.1, and the profile comes from its `user_info` endpoint.
- **Facebook's token endpoint is called with `POST`**, like every other provider's, with the secret in the form. Meta's
  documentation shows `GET` with the secret in the query string. If Meta ever refuses the form, this is where to look.
- **Providers are tested against recorded responses, not against the providers.** The endpoints and the response
  shapes were checked against each provider's documentation; a sign-in with a real account is the application's test.
- **No OAuth 1.0a and no OpenID 2.0.** Both are dead. X is OAuth 2.0 with PKCE only.
- **No JWE, EdDSA, DPoP or pushed authorization requests.** None of the eight providers needs them.

## Next

- **More providers.** GitHub, GitLab, Discord, Yandex, LinkedIn, Twitch, Slack, Spotify, Amazon, Telegram and the rest
  of the well-known ones. A provider is an object with `config`, `apply`, `from` and `profile`, and a case in
  `ProvidersSpec`; the four knobs of `OAuthClientConfig` have covered every deviation so far.
- **`private_key_jwt` client authentication (RFC 7523).** `JwtSigner` and `ClientAuthentication.SecretMinted` are most
  of it; what is missing is the `client_assertion` form of the request.

## Later

- **Coordinated renewal across processes**: a hook of `TokenSource.persisted` for the lock of the store that holds the token.
- **Pushed authorization requests (RFC 9126)** and **DPoP (RFC 9449)**, the two OAuth 2.1-era extensions providers are
  starting to ask for.
- **Dynamic client registration (RFC 7591).**
- **Signed UserInfo responses, EdDSA and JWE**, when a provider we support needs them.
- **Facebook's OpenID Connect flow**, once it leaves testing on Meta's side.
- **More JSON bridges** — play-json, upickle, borer — in the shape `json/circe` already has.
- **An http4s middleware** that adds the token of a `TokenSource` to outgoing requests.

## Never

- OAuth 1.0a and OpenID 2.0.
- The implicit and password grants.
- A client that keeps a session, and so decides where the flow state lives.
- An effect system, a JSON library, an HTTP client or a logging framework as a dependency of `core`.
- Retries, because whether a retry is safe depends on the grant in flight.

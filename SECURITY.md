# Security policy

[← back to the README](README.md)

## Reporting a vulnerability

Do not open a public issue for a security problem. Send a private report to `security@sendline.now` with the affected
module, the version, and the smallest reproduction you have. We answer within five business days and credit the
reporter in the release notes unless asked not to.

## What this library assumes

`oauth4s` is a client: it builds requests, reads responses and verifies tokens. It trusts the configuration it is
given, and it does not defend against a compromised application. The assumptions it does make are enforced:

| Assumption | Where it is enforced |
| --- | --- |
| The authorization server is reached over TLS | `Endpoint` and `Issuer` refuse `http://` except on loopback addresses, in your code and in a discovery document |
| A token endpoint belongs to the issuer that was asked | `Discovery` rejects a metadata document whose `issuer` differs from the requested one, and does not try another document after that |
| The callback belongs to the flow | `complete` compares the `state` in constant time before it believes anything else, then the `iss` of RFC 9207 |
| The flow belongs to the browser | `FlowSeal` encrypts and dates it for a cookie; setting that cookie is the application's part |
| PKCE verifiers, states and nonces are unguessable | 32 bytes each from `SecureRandom` |
| An ID token was signed by the issuer's key | `JwtVerifier` verifies the signature against the JWKS, refuses `crit` headers, weak keys and `alg` values outside the allowed set |
| An ID token is current and meant for this client | `OidcClient` requires `iss`, `sub`, `aud`, `exp` and `iat`, and checks `azp`, `nonce` and `at_hash` |
| The profile is about the user who signed in | `userInfo` and `Provider.login` compare the subject with the one of the ID token |
| A token request goes where it was sent | the adapters do not follow redirects; see the [HTTP clients](docs/http-clients.md#what-every-client-keeps-to) for http4s |
| A response is of a reasonable size | `HttpClient.MaxBodyBytes`, one mebibyte |
| A secret does not end up in a log by accident | secrets, tokens, codes, `state`, requests and responses are masked in `toString`; error messages do not repeat a server's text |

## What the library does not protect against

- **A malicious authorization server.** The client verifies signatures and claims, but a server that issues a token
  for the wrong subject is the server's problem, and OIDC discovery cannot detect it.
- **Logging by the application.** `ClientSecret.value`, `AccessToken.value` and every other `value` accessor returns
  the raw string, and so do `HttpRequest.url`, `HttpRequest.body` and `OAuthError.details`. If your application or your
  HTTP client logs them, the token is in the log. Instagram's token exchange has the secret in its URL.
- **Accounts linked by email.** Two providers that report the same address have not proved that it is the same person.
  See [Profiles and accounts](docs/providers.md#profiles-and-accounts).
- **Who owns the hosts in a metadata document.** Discovery checks that the document speaks for the issuer you asked. It
  cannot tell whether every endpoint in it belongs to the same owner.
- **Token storage.** The library does not persist tokens. Where a refresh token lives, how it is encrypted, and who can
  read it are decisions of the application.
- **Rate limiting and abuse.** A `TokenSource` sends one renewal at a time, but a loop that keeps invalidating the token
  will reach the server as fast as it is answered.

## Supported versions

The latest release is supported. Security fixes are released as patch versions of the current minor line.

## Dependency surface

`oauth4s-core` and `oauth4s-jwt` have no dependencies beyond the JDK. Every other module depends on the library it
wraps, at the versions in `project/Dependencies.scala`, and a vulnerability in one of them is reported here as well.

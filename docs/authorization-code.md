# The authorization code flow

[← back to the README](../README.md) · [all guides](README.md)

The flow with a browser in the middle: configure a client, start the flow, keep it until the user comes back, and
exchange the code. To sign users in, start with the [providers](providers.md) or [OpenID Connect](openid-connect.md),
which add the identity on top of it; everything here holds for them too.

A client is a configuration: who you are, how you authenticate and where the server is.

```scala
val endpoints = Endpoints.of(Endpoint("https://auth.example.com/authorize"), Endpoint("https://auth.example.com/token"))
val config    = OAuthClientConfig(ClientId("client-1"), ClientAuthentication.SecretBasic(ClientSecret("s3cret")), endpoints)
val client    = OAuthClient[IO](config.withScope(Scope.of("read", "write")))

// or from the server's own description: RFC 8414 first, the OpenID configuration second
val discovered: IO[OAuthClient[IO]] =
  OAuthClient.discover[IO](Issuer("https://auth.example.com"), ClientId("client-1"), ClientAuthentication.Public)
```

The flow is two calls, because it is two HTTP requests of yours with a browser round trip between them:

```scala
// the first request: remember the flow, send the browser to its url
def signIn(remember: AuthorizationFlow => IO[Unit]): IO[String] =
  for
    flow <- client.authorize(redirect, AuthorizationOptions.scoped("read").withPrompt("consent"))
    _    <- remember(flow)
  yield flow.url

// the second request: the provider sent the browser back to the redirect URI
def callback(flow: AuthorizationFlow, requestUrl: String): IO[TokenResponse] =
  client.complete(flow, AuthorizationCallback.fromUrl(requestUrl))
```

`complete` returns a `TokenResponse`: `accessToken`, `tokenType`, `expiresIn` and the `expiresAt` computed from it,
`refreshToken`, `scope`, `idToken`, and `raw`, the whole document, for whatever else the server put there. `bearer` is
the access token as an `Either`: a `Left` when the server issued a token of another type, which a bearer header must not
carry.

* [What a flow carries](#what-a-flow-carries)
* [What `complete` checks](#what-complete-checks)
* [Client authentication](#client-authentication)
* [Configuration](#configuration)
* [Options of one flow](#options-of-one-flow)
* [Callbacks](#callbacks)

## What a flow carries

`AuthorizationFlow` is a plain value, and it is the whole state of the flow:

| Field | What it is for |
| --- | --- |
| `url` | where to send the browser |
| `state` | 32 random bytes; the callback must bring it back |
| `redirectUri` | sent again with the code, as the specification requires |
| `verifier` | the PKCE code verifier; its SHA-256 went out in `url` |
| `nonce` | present when the flow asked for one; an ID token must repeat it |
| `attributes` | what you add with `withAttribute`, such as the page to return to |

Where it lives between the two requests is the application's decision, with one condition: only the browser that
started the flow may finish it. A store that is asked by `state` alone does not give that, because an attacker can send
a victim a callback of their own flow. `FlowSeal` gives it without a store: the flow, encrypted and dated, is the value
of a cookie.

```scala
// FlowSeal.generateKey makes the key; keep it with your other secrets
val seal: FlowSeal = FlowSeal(sys.env("OAUTH_FLOW_KEY"))

def started(returnTo: String): IO[(String, String)] = // where to send the browser, and the cookie to give it
  for
    flow   <- client.authorize(redirect)
    cookie <- seal.seal[IO](flow.withAttribute("returnTo", returnTo))
  yield (flow.url, cookie)

def returned(cookie: String, requestUrl: String): IO[(TokenResponse, Option[String])] =
  for
    flow   <- seal.open[IO](cookie) // fails on a cookie that was changed, or is older than ten minutes
    tokens <- client.complete(flow, AuthorizationCallback.fromUrl(requestUrl))
  yield (tokens, flow.attribute("returnTo"))
```

[The recipe](../RECIPES.md#keeping-the-flow-between-two-requests) has the cookie's attributes and the details that differ
for Apple. `flow.toFields` and `AuthorizationFlow.fromFields` are there for a server-side session.

## What `complete` checks

1. The callback is readable, has no `state`, `code`, `error` or `iss` twice, and does not carry a code and an error at
   once. Otherwise `MalformedCallback`.
2. The callback's `state` is the flow's. Otherwise `StateMismatch`: this is the CSRF check.
3. If the configuration knows its issuer and the callback has an `iss`, they are equal. Otherwise `IssuerMismatch`: this
   is the mix-up defence of RFC 9207. With `withRequiredIssuer`, or when the server's metadata announces the parameter,
   a callback without `iss` is an `IssuerMismatch` too.
4. The callback has no `error`. If it has, the flow fails with that error as a `Rejected`. An error is believed only
   after the state was: anyone can send a browser to your redirect URI.
5. There is a `code`.

Only then is the code exchanged, together with the verifier and the redirect URI.

## Client authentication

```scala
val authentication: List[ClientAuthentication] =
  List(
    ClientAuthentication.Public,                              // a browser, a mobile or a desktop application
    ClientAuthentication.SecretBasic(ClientSecret("s3cret")), // Authorization: Basic, what RFC 6749 prefers
    ClientAuthentication.SecretPost(ClientSecret("s3cret")),  // client_id and client_secret in the form
    ClientAuthentication.SecretMinted(minted),                // a secret made for each request, from the time it is made at
  )
```

There is no way to say "Basic, but I forgot the secret". `SecretMinted` takes an `Instant => ClientSecret`, for a secret
that is a function of time: Apple's is a JWT that expires, so it is signed again for every request.

## Configuration

```scala
val tuned: OAuthClientConfig =
  config
    .withRequiredIssuer(Issuer("https://auth.example.com"))                   // the callback must carry it as `iss`, RFC 9207
    .withScope(Scope.of("read"))                                              // what a flow asks for when it names no scope
    .withScopeSeparator(",")                                                  // for the providers that do not use a space
    .withAuthorizationParameter("audience", "https://api.example.com")        // on every authorization request
    .withTokenParameter("resource", "https://a.example", "https://b.example") // on every token request, one value or several
    .forwardingCallbackParameter("device_id")                                 // from the callback into the code exchange
    .withUserAgent("billing/1.4")
```

`Endpoints` is built the same way: `Endpoints.of(authorization, token)` and `withDeviceAuthorization`,
`withRevocation`, `withIntrospection`, `withUserInfo`, `withJwks`, `withEndSession`. A method that needs an endpoint the
client does not have fails with `OAuthError.MissingEndpoint`.

A parameter given twice keeps the last value; several values in one call are sent as several parameters, which is what
`resource` needs. What a call passes wins over the configuration. The parameters the client sets itself — `client_id`,
`state`, `redirect_uri`, `code_challenge`, `grant_type` and the like — are refused: a builder throws, a call fails with
`OAuthError.ReservedParameter`.

An `Endpoint` is absolute, has no fragment and no user name or password in it, and is `https`, or `http` on `localhost`
and `127.0.0.1`. `Endpoint("http://auth.example.com/token")` throws where it is written; `Endpoint.parse` returns an
`Either`, and that is what reads a discovery document, so a server that advertises a plain `http` token endpoint is
refused before a secret is sent to it.

## Options of one flow

```scala
val options: AuthorizationOptions =
  AuthorizationOptions.default
    .withScope(Scope.of("read", "write"))
    .withNonce                 // a nonce in the request and in the flow
    .withPrompt("consent")
    .withLoginHint("ann@example.com")
    .withParameter("ui_locales", "ru")
    .withPkce(PkceMethod.S256) // the default; withoutPkce for a provider that refuses the parameters
```

## Callbacks

```scala
def posted(flow: AuthorizationFlow, requestBody: String): IO[TokenResponse] =
  client.complete(flow, AuthorizationCallback.fromForm(requestBody)) // response_mode=form_post

def denied(requestUrl: String): Option[OAuthError] =
  AuthorizationCallback.fromUrl(requestUrl).error // Some(Rejected(AccessDenied, …)) when the user said no; not checked yet
```

`AuthorizationCallback.fromParameters` takes the parameters when a web framework has already parsed them. The fragment
of a URL is ignored, so Instagram's `#_` is not part of the code.

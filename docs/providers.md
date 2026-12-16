# Providers

[← back to the README](../README.md) · [all guides](README.md)

Sign-in with Google, Microsoft, Apple, Facebook, Instagram, Strava, VK ID and X. A provider is the endpoints, the default
scope and everything the provider does differently, behind one interface:

```scala
val google   = Google[IO](ClientId("…apps.googleusercontent.com"), ClientSecret("…"))
val redirect = RedirectUri("https://app.example.com/callback")

// 1. send the browser to flow.url and keep the flow next to the user's session
val start: IO[AuthorizationFlow] = google.authorize(redirect)

// 2. the provider sends the browser back
def signedIn(flow: AuthorizationFlow, requestUrl: String): IO[Login] =
  google.login(flow, AuthorizationCallback.fromUrl(requestUrl))
```

* [The interface](#the-interface)
* [What differs](#what-differs)
* [Profiles and accounts](#profiles-and-accounts)
* [Google](#google)
* [Microsoft](#microsoft)
* [Apple](#apple)
* [Facebook](#facebook)
* [Instagram](#instagram)
* [Strava](#strava)
* [VK ID](#vk-id)
* [X](#x)
* [Changing what a provider does](#changing-what-a-provider-does)
* [What is not covered](#what-is-not-covered)

## The interface

| Member | What it does |
| --- | --- |
| `authorize(redirectUri, options)` | starts a flow, with the provider's scope unless the options name one |
| `login(flow, callback)` | finishes it: an `Identity`, the tokens and a `UserProfile`; a flow another provider started is refused |
| `profile(tokens, identity)` | the profile again, from tokens you kept; refused when it belongs to someone else |
| `oauth` | the `OAuthClient` underneath: refresh, revoke, anything else |

## What differs

| Provider | Protocol | PKCE | Client authentication | Profile comes from | Email |
| --- | --- | --- | --- | --- | --- |
| `Google` | OAuth 2.0 + OIDC | S256 | secret in the form | the UserInfo endpoint | yes, with `email_verified` |
| `Microsoft` | OAuth 2.0 + OIDC | S256 | secret in the form | Microsoft Graph's UserInfo | yes, never verified |
| `Apple` | OAuth 2.0, OIDC-like | off | an ES256 JWT minted per request | the ID token, and `user` on the first sign-in | yes, may be a relay address |
| `Facebook` | OAuth 2.0 | off | secret in the form | Graph API `/me` | when the user has one |
| `Instagram` | Meta OAuth 2.0 | off | secret in the form | Graph API `/me` | no |
| `Strava` | OAuth 2.0 | off | secret in the form | the `athlete` in the token response | no |
| `VkId` | OAuth 2.1 | S256, mandatory | none: a public client | `user_info`, by `POST` | with the `email` scope |
| `X` | OAuth 2.0 + PKCE | S256, mandatory | Basic, or none for a public client | `/2/users/me` | with the `users.email` scope |

## Profiles and accounts

What `login` puts in the `UserProfile`. Store an account under `login.identity`: the issuer and the subject for OpenID
Connect, the provider's name and its `id` for the rest. It is the only thing a provider promises to keep.

**Do not attach a new sign-in to an existing account because the emails are equal**, not even when `emailVerified` is
`Some(true)`. It says that the provider once checked the address, not that its owner is the person your account belongs
to: addresses are reassigned, and Google vouches for third-party addresses it does not host. Ask the user to sign in to
the existing account first, then attach the new identity to it.

| Provider | `id` | `id` stays the same | `email` | `emailVerified` |
| --- | --- | --- | --- | --- |
| `Google` | `sub` | for the Google account | with the `email` scope | the `email_verified` claim |
| `Microsoft` | `sub` | for the account, and different in each application | the `email` claim | `None`: Microsoft does not verify it, and in a work tenant an administrator sets it |
| `Apple` | `sub` | for the Apple ID, within one developer team | on every sign-in, may be a private relay address | the `email_verified` claim |
| `Facebook` | `id` | for the user, and different in each application | when the user has one | `None` |
| `Instagram` | `user_id` | for the account, and different in each application | never | `None` |
| `Strava` | the athlete's `id` | for the athlete | never | `None` |
| `VkId` | `user_id` | for the VK account | with the `email` scope | `None`: VK ID's `user_info` carries no verification flag, so treat the address as unconfirmed |
| `X` | `id` | for the account | `confirmed_email`, with the `users.email` scope | `Some(true)` when there is one, since X only returns a confirmed address |

## Google

```scala
val google: Provider[IO] = Google[IO](id, secret)

val withRefreshToken: IO[AuthorizationFlow] =
  google.authorize(redirect, Google.Offline) // access_type=offline and prompt=consent
```

Google returns a refresh token on the first consent only; `Google.Offline` asks for consent again so that it returns
one every time. The ID token's issuer is accepted in both spellings Google uses, with and without `https://`, and
`login.identity` always has the first one.

## Microsoft

```scala
val microsoft: Provider[IO] = Microsoft[IO](id, secret)                                 // Tenant.Common: any account
val workOnly: Provider[IO]  = Microsoft[IO](id, secret, Microsoft.Tenant.Organizations) // or Tenant.Consumers

val ownTenant: IO[Provider[IO]] = // one tenant: Tenant.parse reads its id, Tenant.named asks Microsoft for the id of a domain
  Microsoft.Tenant.named[IO]("contoso.com").map(tenant => Microsoft[IO](id, secret, tenant))
```

The multi-tenant endpoints publish an issuer with a placeholder in it, so the issuer cannot be compared as a string.
The token's `tid` claim names its tenant, the issuer must be that tenant's, and `tid` must be a tenant you let in:
`Consumers` is personal accounts only, `Organizations` is everything but them. Microsoft has no email-verified flag and
says not to use the email for authorization; `emailVerified` is `None`.

## Apple

```scala
def apple(p8: String): Provider[IO] =
  val key = JwtSigner.privateKey(p8, "EC").fold(error => throw error.toThrowable, identity)

  Apple[IO](ClientId("com.example.web"), "TEAM123456", "KEY1234567", key) // Services ID, Team ID, Key ID

def appleCallback(provider: Provider[IO], flow: AuthorizationFlow, requestBody: String): IO[Login] =
  provider.login(flow, AuthorizationCallback.fromForm(requestBody)) // Apple posts; `user` comes on the first sign-in only
```

Apple's client secret is a JWT signed with your key, valid for five minutes and made again for each request. Apple has
no profile endpoint: the id and the email come from the ID token, and the name comes once, in the `user` field of the
first callback, so keep it when it arrives. That form passes through the browser, so the name is what the user says it
is, and the email is never read from it. Apple does not allow `localhost` as a redirect URI.

## Facebook

```scala
val facebook: Provider[IO] = Facebook[IO](id, secret)

def sixtyDays(token: AccessToken): IO[TokenResponse] =
  Facebook.longLived(facebook, token) // fb_exchange_token
```

Facebook issues no refresh tokens; a short-lived token is exchanged for one that lasts about sixty days. The Graph API
version is `Facebook.Version` and is a parameter of `Facebook(…)` and `Facebook.config(…)`.

## Instagram

```scala
val instagram: Provider[IO] = Instagram[IO](id, secret)

def instagramSixtyDays(token: AccessToken): IO[TokenResponse] =
  Instagram.longLived[IO](secret, token) // ig_exchange_token, on graph.instagram.com

def instagramAgain(token: AccessToken): IO[TokenResponse] =
  Instagram.refreshed[IO](token) // ig_refresh_token, for a long-lived token that is at least a day old
```

This is the Instagram API with Instagram Login, for professional accounts. The Basic Display API it replaced was shut
down in December 2024.

## Strava

```scala
val strava: Provider[IO] = Strava[IO](id, secret)

val activities: IO[AuthorizationFlow] =
  strava.authorize(redirect, AuthorizationOptions.scoped("read", "activity:read")) // sent as read,activity:read
```

Users can untick scopes on Strava's consent screen. What they granted is in the callback, not in the token response:
`callback.parameter("scope").map(Scope.parse(_, ","))`. It came through the browser, so use it to decide what to show and
let Strava's API decide what is allowed. Strava rotates refresh tokens, and the old one stops working at once.

## VK ID

```scala
val vk: Provider[IO] = VkId[IO](id)

def vkAgain(token: RefreshToken, callback: AuthorizationCallback, state: State): IO[TokenResponse] =
  VkId.refresh(vk, token, callback.parameter(VkId.DeviceId).getOrElse(""), state) // the device_id of the first callback
```

VK ID returns a `device_id` on the callback and wants it back in the code exchange and in every refresh; the exchange is
handled, the refresh needs the value you kept. Errors arrive with HTTP 200 and are read as errors all the same.
`VkId.config(clientId, serviceToken)` adds the service token of a confidential application.

## X

```scala
val x: Provider[IO]       = X[IO](id, secret) // a confidential client: Basic authentication
val xPublic: Provider[IO] = X.public[IO](id)  // a public client: PKCE alone

val xWithRefreshToken: IO[AuthorizationFlow] =
  x.authorize(redirect, AuthorizationOptions.default.withScope(X.Offline)) // adds offline.access
```

An authorization code from X lives thirty seconds. The email is in the profile only when the application asks for the
`users.email` scope.

## Changing what a provider does

Every provider object has `config(…)`, which returns the configuration it would use, and `from(config)`, which builds
the provider from one you changed. Each `profile(json)` is a pure function you can test against a recorded response.

```scala
val olderGraph: Provider[IO] =
  Facebook.from(Facebook.config(id, secret, version = "v26.0").withScope(Scope.of("public_profile")))

def whoIs(provider: Provider[IO], tokens: TokenResponse, identity: Identity): IO[UserProfile] =
  provider.profile(tokens, identity) // the profile again, later, from tokens you kept; refused when it is someone else's

def revoke(tokens: TokenResponse): IO[Unit] =
  google.oauth.revokeAccessToken(tokens.accessToken) // the OAuth client underneath, for everything else
```

For a provider that is not in the list, see [a provider of your own](../RECIPES.md#a-provider-of-your-own).

## What is not covered

What could not be confirmed or is not verified, such as VK ID's `id_token`, is in the
[known gaps](../ROADMAP.md#known-gaps). When each provider was last checked, and against what, is in
[COMPATIBILITY.md](../COMPATIBILITY.md#what-the-providers-were-checked-against).

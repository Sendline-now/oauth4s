# oauth4s guides

[← back to the README](../README.md)

Each guide starts with a working example and then lists the details. Read [Getting started](getting-started.md) first;
the rest can be read in any order.

## Signing users in

| Guide | Read it when you want to |
| --- | --- |
| [Getting started](getting-started.md) | install the library, understand the quick start, or run a sign-in without an account |
| [Providers](providers.md) | use Google, Microsoft, Apple, Facebook, Instagram, Strava, VK ID or X, or decide how to store and link accounts |
| [OpenID Connect](openid-connect.md) | use any other OpenID Connect server, verify an ID token, or sign a user out |
| [The authorization code flow](authorization-code.md) | configure a client, keep the flow between two requests, or learn what is checked |
| [Coming from sttp-oauth2](coming-from-sttp-oauth2.md) | move an application from sttp-oauth2, its stored tokens and the sign-ins in progress |

## Tokens and APIs

| Guide | Read it when you want to |
| --- | --- |
| [Other grants and fresh tokens](other-grants.md) | get a token for a service, renew a user's token, or sign in a device |
| [JWT, JWK and JWKS](jwt.md) | check the bearer tokens your API receives, or sign a token |
| [Errors](errors.md) | tell a refusal from a network failure, or decide what to log |

## Fitting it into your application

| Guide | Read it when you want to |
| --- | --- |
| [Runtimes](runtimes.md) | use ZIO, Kyo, rapid, ox or `Try`, or write a runtime |
| [HTTP clients](http-clients.md) | use the HTTP client you already have, or change a limit or a timeout |
| [JSON codecs](json-codecs.md) | decode a profile with circe, zio-json or jsoniter, or store a token |
| [Testing](testing.md) | test a sign-in or a token request with no provider |

## Other documents

* [RECIPES.md](../RECIPES.md): longer answers to what wiring a service asks for.
* [CHANGELOG.md](../CHANGELOG.md): what changed in each release.
* [COMPATIBILITY.md](../COMPATIBILITY.md): the compatibility policy, the migration guides, the specifications implemented.
* [DESIGN.md](../DESIGN.md): why the API has the shape it has.
* [SECURITY.md](../SECURITY.md): what the library enforces, what it leaves to you, and how to report a problem.
* [BENCHMARKS.md](../BENCHMARKS.md): what verifying a token and getting one cost next to other libraries, and how it was measured.
* [ROADMAP.md](../ROADMAP.md): known gaps and what is planned.
* [examples/](../examples/src/main/scala/oauth4s/examples): runnable applications.

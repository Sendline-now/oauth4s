# Benchmarks

[← back to the README](README.md)

What it costs `oauth4s` to verify a token next to Nimbus JOSE+JWT, jose4j, auth0 java-jwt and jwt-scala, how fast it gets
a token from an authorization server next to the Nimbus OAuth 2.0 SDK and sttp-oauth2, and what its JSON codecs, HTTP
clients and runtimes cost. Every number here is the time or the memory of **one operation, so lower is better**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="benchmarks/charts/verify-dark.svg">
  <img src="benchmarks/charts/verify-light.svg" width="480" alt="Time to verify one RS256 token: oauth4s 22.3 µs, Nimbus JOSE+JWT 31.1 µs, jose4j 30.8 µs, auth0 java-jwt 21.6 µs, jwt-scala 23.7 µs. One ES256 token: oauth4s 337 µs, Nimbus JOSE+JWT 344 µs, jose4j 342 µs, auth0 java-jwt 337 µs, jwt-scala 340 µs">
</picture>

* **Verifying an RS256 access token takes 22.3 µs and 23 KB with `oauth4s`**, a quarter less than Nimbus JOSE+JWT and
  jose4j, 31 µs. auth0 java-jwt is the fastest at 21.6 µs and 18 KB, with keys built for it in advance.
* **ES256 takes about 340 µs with every library**, fifteen times RS256. That is the JDK's ECDSA, not the library.
* **Getting a token with client credentials takes 0.75 ms with `oauth4s`** and 0.78 ms with sttp-oauth2. The Nimbus
  OAuth 2.0 SDK is the fastest, 0.67 ms. `oauth4s` allocates the least: 32 KB against 56 and 61 KB.
* **The built-in JSON codec reads a token's header and claims in 1.4 µs**, between jsoniter-scala, 1.0 µs, and circe,
  1.8 µs. Next to the 22 µs of the signature, the difference is about 1%.

On this page:

* [Verifying a token](#verifying-a-token)
* [Getting a token from the server](#getting-a-token-from-the-server)
* [Reading the server's documents](#reading-the-servers-documents)
* [JSON codecs](#json-codecs)
* [HTTP clients](#http-clients)
* [Choosing a runtime](#choosing-a-runtime)
* [Getting the most out of oauth4s](#getting-the-most-out-of-oauth4s)
* [How it was measured](#how-it-was-measured)

## Verifying a token

An API that accepts bearer tokens verifies one on every request, so this is the number that adds up. Each library takes
the same token and does the same work: it splits the token, reads the header and the claims, finds the key by its `kid`,
checks the signature, and checks the claims.

* **The key set** has four keys: two RSA keys of 2048 bits and two EC keys on P-256, each with `kid`, `use` and `alg`.
  The tokens are signed with the second key of each kind, so finding the key is part of the work.
* **The token** is an access token of 16 claims, among them a list of three roles and a nested `tenant` object. The
  claims are 560 bytes of JSON, and the token is about 1.1 KB with RS256 and 0.9 KB with ES256.
* **The rules** are the same for all: only RS256 and ES256 are accepted, `exp` must be present and in the future, `nbf`
  must be in the past, `iss` must match exactly, and `aud` must contain `orders-api`, all with 60 seconds of leeway.
* **Each library is set up the way its documentation recommends**, once, before the measurement:

| Library | What is measured |
| --- | --- |
| **oauth4s** | `JwtVerifier.verify` with a parsed `Jwks` and `JwtValidation.of(issuer, audience)` |
| Nimbus JOSE+JWT | `DefaultJWTProcessor` with a `JWSVerificationKeySelector` over an `ImmutableJWKSet`, and a `DefaultJWTClaimsVerifier` |
| jose4j | a `JwtConsumer` from `JwtConsumerBuilder` with a `JwksVerificationKeyResolver` |
| auth0 java-jwt | `JWT.require(...)` with an `RSAKeyProvider` or an `ECDSAKeyProvider` that returns the key for a `kid` |
| jwt-scala | `JwtCirce.decode` with the key that `JwtCirce.parseJwkSet` read for the token's `kid` |

Two of them need help to do the same work, and the help makes their numbers a little better than they would be in an
application:

* **auth0 java-jwt has no JWKS parser.** Its companion library, jwks-rsa, fetches the key set over HTTP. So java-jwt is
  given Java keys that are already built, and one verifier per algorithm, which saves it the choice of algorithm.
* **jwt-scala has no lookup by `kid`, and checks only the signature and the times.** The benchmark reads the header to
  find the key, and checks the issuer and the audience itself.

Before it measures, each benchmark checks that the library accepts the token and refuses four others: one signed by a
different key under the same `kid`, one for another audience, one from another issuer, and one that has expired.

Time:

<!-- report:verify-time -->

| Operation | **oauth4s** | Nimbus JOSE+JWT | jose4j | auth0 java-jwt | jwt-scala |
| --- | ---: | ---: | ---: | ---: | ---: |
| Verify an RS256 token, 2048-bit key | 22.3 µs | 31.1 µs | 30.8 µs | 21.6 µs | 23.7 µs |
| Verify an ES256 token, P-256 key | 337 µs | 344 µs | 342 µs | 337 µs | 340 µs |
| Read a new key set, then verify an RS256 token | 24.9 µs | 36.8 µs | 45.6 µs | — | 27.9 µs |

<!-- /report -->

Memory allocated in the JVM:

<!-- report:verify-memory -->

| Operation | **oauth4s** | Nimbus JOSE+JWT | jose4j | auth0 java-jwt | jwt-scala |
| --- | ---: | ---: | ---: | ---: | ---: |
| Verify an RS256 token, 2048-bit key | 22.9 KB | 36.6 KB | 118 KB | 17.8 KB | 29.2 KB |
| Verify an ES256 token, P-256 key | 43.0 KB | 56.9 KB | 139 KB | 38.8 KB | 54.1 KB |
| Read a new key set, then verify an RS256 token | 41.5 KB | 53.3 KB | 247 KB | — | 47.7 KB |

<!-- /report -->

### What to take from it

* **Most of the time is the signature, and every library leaves it to the JDK.** All five check it with
  `java.security.Signature`, so the differences between the columns are what each library does around it: reading the
  JSON, finding the key and checking the claims. For `oauth4s` the JSON part is 1.4 µs, about 6% of the 22.3 µs (see
  "Token header and claims" in [JSON codecs](#json-codecs)). auth0 java-jwt, `oauth4s` and jwt-scala are within 2.1 µs of
  each other; Nimbus JOSE+JWT and jose4j take 9 µs more than `oauth4s`.
* **ES256 costs every library the same, about 340 µs**, fifteen times RS256. The JDK verifies an ECDSA signature much
  more slowly than an RSA one, and that cost hides every difference between the libraries.
* **auth0 java-jwt allocates the least**, 18 KB per RS256 token, then `oauth4s` with 23 KB, jwt-scala with 29 KB and Nimbus
  JOSE+JWT with 37 KB. jose4j allocates 118 KB, five times `oauth4s`.
* **The last row happens once per key set, not once per request.** It is what a service pays when the provider rotates
  its keys: it reads the new key set, builds a Java key from the JWK, and verifies the first token. `oauth4s` keeps the
  key it built in the `Jwk`, so the next token signed by that key costs what the first row says. `oauth4s` is the
  fastest here, 24.9 µs, against 27.9 µs with jwt-scala, 36.8 µs with Nimbus JOSE+JWT and 45.6 µs with jose4j.

## Getting a token from the server

A service that calls other services asks an authorization server for a token with client credentials, and an
application that acts for a user refreshes the user's token when it expires. Each client talks to the same server, over
the same loopback interface, as the same client with the same scope:

* **The server** is [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server) 8.1.0 in a container. It signs
  every access token it issues with RS256, and keeps its refresh tokens in memory.
* **Get a token with client credentials** sends `grant_type=client_credentials` and the scope `read`, and reads the
  response into the client's token type.
* **Refresh a token** sends `grant_type=refresh_token` with a refresh token that the benchmark obtained once, through the
  authorization code flow, before it measures. The server does not rotate refresh tokens, so the same one works every
  time.
* **Every client authenticates with `client_secret_post`**, the secret in the form, which is the only way sttp-oauth2
  sends it.
* **Every call is a blocking call, one at a time.** The Nimbus SDK and sttp-oauth2 block by design. `oauth4s` on `Try`
  blocks like them; on cats-effect and ZIO each call is run to the end with the runtime's own way to run an effect and
  wait for it, which is part of the time.

| Client | What is measured |
| --- | --- |
| Nimbus OAuth 2.0 SDK | a `TokenRequest` sent with `toHTTPRequest().send()`, and `TokenResponse.parse` |
| sttp-oauth2 | `ClientCredentials.requestToken` and `AuthorizationCode.refreshAccessToken` on sttp's `DefaultSyncBackend`, with its circe decoders |
| **oauth4s** | `OAuthClient.clientCredentials` and `OAuthClient.refresh` with `JdkHttpClient` and the built-in JSON codec |

All of them keep the connection open between calls. The Nimbus SDK uses `HttpURLConnection`; the others use the JDK's
`java.net.http.HttpClient`. Before it measures, the benchmark checks that every client gets a token for both operations.

Time:

<!-- report:clients-time -->

| Operation | Nimbus OAuth 2.0 SDK | sttp-oauth2 | **oauth4s**, `Try` | **oauth4s**, cats-effect | **oauth4s**, ZIO |
| --- | ---: | ---: | ---: | ---: | ---: |
| Get a token with client credentials | 0.67 ms | 0.78 ms | 0.75 ms | 0.80 ms | 0.79 ms |
| Refresh a token | 0.67 ms | 0.78 ms | 0.75 ms | 0.80 ms | 0.79 ms |

<!-- /report -->

Memory allocated in the JVM:

<!-- report:clients-memory -->

| Operation | Nimbus OAuth 2.0 SDK | sttp-oauth2 | **oauth4s**, `Try` | **oauth4s**, cats-effect | **oauth4s**, ZIO |
| --- | ---: | ---: | ---: | ---: | ---: |
| Get a token with client credentials | 61.4 KB | 55.8 KB | 32.2 KB | 34.3 KB | 34.2 KB |
| Refresh a token | 62.3 KB | 52.4 KB | 33.0 KB | 35.1 KB | 35.0 KB |

<!-- /report -->

### What to take from it

* **Most of the time is the server.** It signs an RSA token for every request, and the client has little left to win.
* **The Nimbus OAuth 2.0 SDK is the fastest, by about 0.1 ms.** It takes 0.67 ms for client credentials and for a
  refresh. `oauth4s` on `Try` takes 0.75 ms and sttp-oauth2 0.78 ms. The two of them send through the JDK's
  `HttpClient`, which is asynchronous inside even for a blocking call; the Nimbus SDK sends through the blocking
  `HttpURLConnection`. `oauth4s` builds that client without a thread pool of its own, which leaves one handoff between
  threads on the way back where the default leaves two.
* **`oauth4s` allocates the least**, 32 KB per call, about half of the Nimbus SDK's 61 KB and 60% of sttp-oauth2's 52
  to 56 KB. The memory leaves the server out, so this difference stays on any network.
* **cats-effect and ZIO add 0.04 to 0.05 ms** to a call next to `Try`, and 2 KB: the time to start the effect and wait
  for its result from a plain thread.
* **A network makes these differences smaller.** Here the server is on the same machine. The memory stays the same
  wherever the server is.

## Reading the server's documents

The client reads a token response once per token and a discovery document once per process, so this part matters less
than the two above. There is no server here. The token response carries an access token and an ID token, six fields and
about 2.2 KB. The discovery document has 30 fields, in the shape a Keycloak realm publishes.

| Library | What is measured |
| --- | --- |
| **oauth4s** | `TokenResponse.fromJson` and `ServerMetadata.fromJson` after the built-in codec parses the text |
| Nimbus OAuth 2.0 SDK | `TokenResponse.parse` on the `JSONObject` of `JSONObjectUtils.parse`, and `OIDCProviderMetadata.parse` |
| sttp-oauth2 | its circe decoder for `OAuth2TokenResponse`; it does not read discovery documents |

Each library keeps the ID token as text here. Verifying it is the first part of this page.

Time:

<!-- report:documents-time -->

| Document | **oauth4s** | Nimbus OAuth 2.0 SDK | sttp-oauth2 |
| --- | ---: | ---: | ---: |
| Token response with an ID token | 1.48 µs | 1.27 µs | 1.18 µs |
| Discovery document of 30 fields | 5.67 µs | 8.91 µs | — |

<!-- /report -->

Memory allocated in the JVM:

<!-- report:documents-memory -->

| Document | **oauth4s** | Nimbus OAuth 2.0 SDK | sttp-oauth2 |
| --- | ---: | ---: | ---: |
| Token response with an ID token | 5.98 KB | 5.36 KB | 4.15 KB |
| Discovery document of 30 fields | 18.5 KB | 20.3 KB | — |

<!-- /report -->

`oauth4s` reads the discovery document in 5.7 µs, a third less than the Nimbus SDK's 8.9 µs. It is the slowest on the
token response, 1.48 µs against 1.27 and 1.18 µs, and sttp-oauth2 allocates the least there. Both happen far less often
than a request, so none of it shows next to the 0.7 ms of a round trip.

## JSON codecs

`oauth4s-core` has a JSON codec of its own and no dependencies. `oauth4s-circe`, `oauth4s-zio-json` and
`oauth4s-jsoniter` provide a `given JsonCodec` that parses with that library instead (see
[JSON codecs](docs/json-codecs.md)). The same four documents are read with each:

* **Token header and claims** is `UnverifiedJwt.parse` on the RS256 access token from above: three base64url decodes and
  two JSON objects. It is the JSON part of every verification.
* **Token response** and **Discovery document** are the documents of the previous section.
* **Key set** is `Jwks.parse` on the key set of four keys.

Time:

<!-- report:codecs-time -->

| Codec | Token header and claims | Token response | Key set | Discovery document |
| --- | ---: | ---: | ---: | ---: |
| **Built-in** | 1.39 µs | 1.50 µs | 1.86 µs | 5.62 µs |
| circe | 1.76 µs | 1.63 µs | 2.44 µs | 6.96 µs |
| zio-json | 2.04 µs | 3.33 µs | 3.06 µs | 7.74 µs |
| jsoniter-scala | 1.04 µs | 0.98 µs | 1.71 µs | 5.06 µs |

<!-- /report -->

Memory allocated in the JVM:

<!-- report:codecs-memory -->

| Codec | Token header and claims | Token response | Key set | Discovery document |
| --- | ---: | ---: | ---: | ---: |
| **Built-in** | 13.0 KB | 5.84 KB | 11.8 KB | 18.5 KB |
| circe | 15.4 KB | 6.76 KB | 16.0 KB | 24.8 KB |
| zio-json | 16.8 KB | 13.5 KB | 17.5 KB | 30.5 KB |
| jsoniter-scala | 12.4 KB | 7.83 KB | 14.2 KB | 21.1 KB |

<!-- /report -->

jsoniter-scala is the fastest on every document, 10 to 40% ahead of the built-in codec, which is second on all four.
circe and zio-json are slower than the built-in codec and allocate more. On a verification the gap
between the built-in codec and jsoniter-scala is 0.35 µs, under 2% of an RS256 signature.

The reason to import a JSON library's codec is to decode your own types with its decoders, and to have one parser in the
process instead of two, more than speed.

## HTTP clients

`oauth4s` sends its requests through an `HttpClient[F]`, and three are provided (see [HTTP clients](docs/http-clients.md)).
The same two operations as above, on cats-effect:

* **JDK `HttpClient`** is `JdkHttpClient`, on `java.net.http.HttpClient`, with no dependencies.
* **http4s Ember** is `Http4sHttpClient` on the client of `EmberClientBuilder.default`.
* **sttp, `HttpClient` backend** is `SttpHttpClient` on sttp's `HttpClientCatsBackend`.

Time:

<!-- report:http-time -->

| Operation | JDK `HttpClient` | http4s Ember | sttp, `HttpClient` backend |
| --- | ---: | ---: | ---: |
| Get a token with client credentials | 0.80 ms | 0.90 ms | 0.87 ms |
| Refresh a token | 0.80 ms | 0.89 ms | 0.88 ms |

<!-- /report -->

Memory allocated in the JVM:

<!-- report:http-memory -->

| Operation | JDK `HttpClient` | http4s Ember | sttp, `HttpClient` backend |
| --- | ---: | ---: | ---: |
| Get a token with client credentials | 34.3 KB | 129 KB | 62.5 KB |
| Refresh a token | 35.1 KB | 130 KB | 63.3 KB |

<!-- /report -->

`JdkHttpClient` is the fastest, 0.80 ms against 0.87 ms through sttp and 0.90 ms through Ember. It also allocates the
least, 34 KB against 63 KB through sttp and 129 KB through Ember. Use the client the application already has: one
connection pool is worth more than these differences.

## Choosing a runtime

The API is the same on all of them, so this is a choice between effect systems and not between features. The same two
operations as above, with `JdkHttpClient`:

Time:

<!-- report:runtimes-time -->

| Operation | `Try` | cats-effect | ZIO | rapid | Kyo |
| --- | ---: | ---: | ---: | ---: | ---: |
| Get a token with client credentials | 0.75 ms | 0.80 ms | 0.79 ms | 0.75 ms | 0.86 ms |
| Refresh a token | 0.75 ms | 0.80 ms | 0.79 ms | 0.75 ms | 0.84 ms |

<!-- /report -->

Memory allocated in the JVM:

<!-- report:runtimes-memory -->

| Operation | `Try` | cats-effect | ZIO | rapid | Kyo |
| --- | ---: | ---: | ---: | ---: | ---: |
| Get a token with client credentials | 32.2 KB | 34.3 KB | 34.2 KB | 32.8 KB | 36.2 KB |
| Refresh a token | 33.0 KB | 35.1 KB | 35.0 KB | 33.6 KB | 37.0 KB |

<!-- /report -->

* If your application already uses a runtime, stay with it. The five are within 0.11 ms of each other, a seventh of the
  round trip, and within 4 KB.
* `Try` needs no runtime at all and blocks the calling thread.
* These are calls one at a time. They say nothing about how a runtime schedules thousands of fibers.

## Getting the most out of oauth4s

### Keep the key set

`JwksSource.remote` fetches the provider's key set once and keeps it for an hour. A token with a `kid` it does not know
makes it fetch the set again, at most once a minute, and callers that arrive meanwhile wait for the same request. Each
`Jwk` keeps the Java key it built, so a key costs the last row of the first table once, and every token after that costs
one of the first two rows. Parsing the key set for every request would pay the last row every time.

### Keep the token

`TokenSource.clientCredentials` keeps the token and asks for a new one shortly before it expires. Callers that arrive
while a request is out share its answer. A service that calls `clientCredentials` for every request pays the round trip
of the second table every time; one that keeps a `TokenSource` pays it once per token lifetime.

## How it was measured

Measured with [JMH](https://github.com/openjdk/jmh) on December 20, 2026. The code is in [benchmarks](benchmarks/src/main/scala/oauth4s/benchmarks):
`VerifyBenchmark` and `KeySetBenchmark` for verifying tokens and `CodecBenchmark` for the codecs; and in
[benchmarks/client](benchmarks/client/src/main/scala/oauth4s/benchmarks): `ClientBenchmark` for the server, the HTTP
clients and the runtimes, and `DocumentBenchmark` for the documents.

* One call at a time, from one thread. Each number is the mean of 3 JVMs with 5 iterations each, after a warmup.
* JMH's 99.9% error is 2% of the score on the median and at most 7% in the token and codec suites, and 3% on the
  median and at most 6% in the client suite. Read smaller differences as none.
* Each benchmark first checks that every library gives the right answer, and the token benchmarks that every library
  refuses the four bad tokens.
* The memory is what the client allocates in the JVM. It leaves out the server.
  Memory is in decimal units: 1 KB is 1,000 bytes.
* The server and the JVM run in two containers that share a loopback interface, on separate CPU sets.

| | |
| --- | --- |
| Machine | Intel Core i7-13700KF, 64 GB, Windows 11 with WSL 2: Ubuntu 24.04, 24 CPUs and 31 GB, Docker 29.10.2 |
| Server | mock-oauth2-server 8.1.0 |
| JVM | Temurin 25.0.5.1+2, G1, a 1 GB heap |
| Token libraries | Nimbus JOSE+JWT 10.11.1, jose4j 0.9.7, auth0 java-jwt 4.6.2, jwt-scala 12.0.1 (`jwt-circe`) |
| OAuth clients | Nimbus OAuth 2.0 SDK 11.39.1, sttp-oauth2 0.21.0 with circe |
| JSON | circe 0.14.17, zio-json 1.1.3, jsoniter-scala 2.45.0 |
| HTTP | http4s 0.23.39 with Ember, sttp client 4.1.6 |
| Runtimes | cats-effect 3.7.1, ZIO 2.1.28, rapid 2.10.0, Kyo 1.0.0-RC7 |

### Reproducing the run

It needs Linux, JDK 25, sbt, Docker and Python 3. The [runner](benchmarks/run-linux.sh) starts a disposable
mock-oauth2-server and stops it at the end.

```bash
SMOKE=1 bash benchmarks/run-linux.sh                       # a few minutes: checks the setup
bash benchmarks/run-linux.sh                               # everything, about 45 minutes
SUITES="Verify Client" bash benchmarks/run-linux.sh        # only these suites
python3 benchmarks/report.py target/jmh-<date> --write BENCHMARKS.md README.md   # the tables and charts of this page
```

By default the JVM takes CPUs 0–15 and the server 16–23. On a smaller machine set `JVM_CPUS` and `SERVER_CPUS` to two
sets that do not overlap.

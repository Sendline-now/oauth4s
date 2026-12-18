# Benchmarks

[← back to the README](README.md)

What it costs `oauth4s` to verify a token next to Nimbus JOSE+JWT, jose4j, auth0 java-jwt and jwt-scala, how fast it gets
a token from an authorization server next to the Nimbus OAuth 2.0 SDK and sttp-oauth2, and what its JSON codecs, HTTP
clients and runtimes cost. Every number here is the time or the memory of **one operation, so lower is better**.

<!-- after the run: put the numbers of the chart into the alt text: the time to verify an RS256 and an ES256 token with each library -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="benchmarks/charts/verify-dark.svg">
  <img src="benchmarks/charts/verify-light.svg" width="480" alt="Time to verify one RS256 token and one ES256 token with oauth4s, Nimbus JOSE+JWT, jose4j, auth0 java-jwt and jwt-scala">
</picture>

<!-- after the run: four bold bullets, each with its numbers:
* the time and the memory to verify an RS256 access token with oauth4s, next to the fastest and the slowest of the others;
* the same for ES256, and how ES256 compares with RS256;
* a token request with client credentials: oauth4s next to the Nimbus OAuth 2.0 SDK and sttp-oauth2, in time and in memory,
  and how much of the time is the server;
* the built-in JSON codec next to circe, zio-json and jsoniter-scala on the claims of a token.
-->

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
<!-- /report -->

Memory allocated in the JVM:

<!-- report:verify-memory -->
<!-- /report -->

### What to take from it

* **Most of the time is the signature, and every library leaves it to the JDK.** All five check it with
  `java.security.Signature`, so the differences between the columns are what each library does around it: reading the
  JSON, finding the key and checking the claims.
  <!-- after the run: say how much of oauth4s's time is not the signature, using "Token header and claims" in "JSON codecs" -->
* <!-- after the run: say how ES256 compares with RS256 for every library, and that it is the algorithm, not the library -->
* <!-- after the run: compare the memory: which library allocates the least per token, and how oauth4s compares -->
* **The last row happens once per key set, not once per request.** It is what a service pays when the provider rotates
  its keys: it reads the new key set, builds a Java key from the JWK, and verifies the first token. `oauth4s` keeps the
  key it built in the `Jwk`, so the next token signed by that key costs what the first row says.
  <!-- after the run: say which library is the fastest on this row, and by how much -->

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
<!-- /report -->

Memory allocated in the JVM:

<!-- report:clients-memory -->
<!-- /report -->

### What to take from it

* **Most of the time is the server.** It signs an RSA token for every request, and the client has little left to win.
  <!-- after the run: say how close the clients are in time, and which one is the fastest -->
* <!-- after the run: compare the memory, which leaves the server out: oauth4s next to the Nimbus SDK and sttp-oauth2 -->
* <!-- after the run: say what running each call through cats-effect or ZIO adds next to `Try` -->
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
<!-- /report -->

Memory allocated in the JVM:

<!-- report:documents-memory -->
<!-- /report -->

<!-- after the run: one or two sentences on what stands out, with numbers -->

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
<!-- /report -->

Memory allocated in the JVM:

<!-- report:codecs-memory -->
<!-- /report -->

<!-- after the run: say how the built-in codec compares with the fastest of the three, and whether it matters next to a signature -->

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
<!-- /report -->

Memory allocated in the JVM:

<!-- report:http-memory -->
<!-- /report -->

<!-- after the run: say which client is the fastest and which allocates the least, and that the choice should follow the client the application already has -->

## Choosing a runtime

The API is the same on all of them, so this is a choice between effect systems and not between features. The same two
operations as above, with `JdkHttpClient`:

Time:

<!-- report:runtimes-time -->
<!-- /report -->

Memory allocated in the JVM:

<!-- report:runtimes-memory -->
<!-- /report -->

* If your application already uses a runtime, stay with it.
  <!-- after the run: say how large the differences are next to the round trip -->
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

<!-- after the run: the dates of the run -->
Measured with [JMH](https://github.com/openjdk/jmh). The code is in [benchmarks](benchmarks/src/main/scala/oauth4s/benchmarks):
`VerifyBenchmark` and `KeySetBenchmark` for verifying tokens and `CodecBenchmark` for the codecs; and in
[benchmarks/client](benchmarks/client/src/main/scala/oauth4s/benchmarks): `ClientBenchmark` for the server, the HTTP
clients and the runtimes, and `DocumentBenchmark` for the documents.

* One call at a time, from one thread. Each number is the mean of 3 JVMs with 5 iterations each, after a warmup.
* <!-- after the run: the largest JMH 99.9% error as a share of the score, for the token suites and for the client suite. Read smaller differences as none. -->
* Each benchmark first checks that every library gives the right answer, and the token benchmarks that every library
  refuses the four bad tokens.
* The memory is what the client allocates in the JVM. It leaves out the server.
* The server and the JVM run in two containers that share a loopback interface, on separate CPU sets.

| | |
| --- | --- |
| Machine | <!-- after the run: CPU, RAM, OS --> |
| Server | mock-oauth2-server 8.1.0 |
| JVM | <!-- after the run: the JDK from java.txt -->, G1, a 1 GB heap |
| Token libraries | Nimbus JOSE+JWT 10.11.1, jose4j 0.9.7, auth0 java-jwt 4.6.2, jwt-scala 12.0.1 (`jwt-circe`) |
| OAuth clients | Nimbus OAuth 2.0 SDK 11.39.1, sttp-oauth2 0.21.0 with circe |
| JSON | circe 0.14.17, zio-json 1.1.3, jsoniter-scala 2.45.0 |
| HTTP | http4s 0.23.39 with Ember, sttp client 4.1.4 |
| Runtimes | cats-effect 3.7.1, ZIO 2.1.27, rapid 2.10.0, Kyo 1.0.0-RC7 |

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

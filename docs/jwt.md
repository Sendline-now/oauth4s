# JWT, JWK and JWKS

[← back to the README](../README.md) · [all guides](README.md)

`oauth4s-jwt` works on its own, on `java.security` only. It is what a resource server needs to check the bearer
tokens it is sent.

```scala
val keys: JwksSource[IO] = JwksSource.remote[IO](Endpoint("https://auth.example.com/jwks"))

val rules: JwtValidation =
  JwtValidation
    .of(issuer = "https://auth.example.com", audience = "https://api.example.com")
    .withLeeway(30.seconds)

def verified(token: String): IO[Jwt] =
  JwtVerifier.verify[IO](token, keys, rules) // fails with a JwtException; refetches the keys on an unknown key id

def offline(token: String, jwks: Jwks): Either[JwtError, Jwt] =
  JwtVerifier.verify(token, jwks, rules, Instant.now()) // no effect, no network
```

The key set is fetched once and shared. How long it is kept, and what happens when the keys rotate, is in
[The provider's keys](openid-connect.md#the-providers-keys).

* [Access tokens](#access-tokens)
* [Claims and rules of your own](#claims-and-rules-of-your-own)
* [Algorithms and keys](#algorithms-and-keys)
* [Signing](#signing)

## Access tokens

`JwtValidation.accessToken` is the profile of RFC 9068: the issuer, the audience of your API, the type `at+jwt`, and the
claims an access token must have. [The recipe](../RECIPES.md#protecting-your-own-api) turns it into a guard for a route,
and says what to do with a server that does not follow the RFC.

```scala
def atTheApi(token: String): IO[Jwt] = // an access token of RFC 9068: its type, its audience and its claims, so an ID token is refused
  JwtVerifier.verify[IO](token, keys, JwtValidation.accessToken("https://auth.example.com", "https://api.example.com"))

def unchecked(token: String): Either[JwtError, UnverifiedJwt] =
  UnverifiedJwt.parse(token) // for a log or a debugger: nothing here has been verified, and the type says so
```

## Claims and rules of your own

A `Jwt` has been verified. `jwt.claims` has the standard claims by name, and `claims.raw` is the whole document. A
validation requires `exp`, forgives a minute of clock skew, and accepts asymmetric algorithms only; `withRequired`,
`withLeeway`, `withAlgorithms`, `withType` and `withCheck` change that:

```scala
def read(jwt: Jwt): (Option[String], Vector[String], Option[Instant], Vector[String]) =
  (jwt.claims.subject, jwt.claims.audience, jwt.claims.expiresAt, jwt.claims.raw.strings("roles"))

val stricter: JwtValidation =
  rules
    .withAlgorithms(JwsAlgorithm.ES256, JwsAlgorithm.RS256) // the default is every asymmetric algorithm
    .withCheck(claims => Either.cond(claims.string("tenant").contains("acme"), (), JwtError.InvalidClaim("tenant", "another tenant's token")))
```

## Algorithms and keys

| Family | Algorithms | Key |
| --- | --- | --- |
| RSA PKCS#1 | `RS256`, `RS384`, `RS512` | JWK `RSA` |
| RSA PSS | `PS256`, `PS384`, `PS512` | JWK `RSA` |
| ECDSA | `ES256`, `ES384`, `ES512` | JWK `EC` on `P-256`, `P-384`, `P-521` |
| HMAC | `HS256`, `HS384`, `HS512` | JWK `oct`; not accepted unless `withAlgorithms` names it |

The algorithm of a token has to be on the validation's list and has to fit the key: a token signed with a public key
used as an HMAC secret is refused, not verified. An RSA key is at least 2048 bits, an HMAC key at least as long as the
digest, and a key whose `use` or `key_ops` says it is for something else is not tried. A key set with a key the library
cannot use — an `OKP` key, a broken one — still serves the rest.

## Signing

```scala
def signed(key: PrivateKey, now: Instant): Either[JwtError, String] =
  val claims = Json.obj("iss" -> Json.str("billing"), "aud" -> Json.str("https://auth.example.com"), "exp" -> Json.num(now.getEpochSecond + 300))

  JwtSigner.sign(claims, JwsAlgorithm.ES256, key, Some("key-1"))

def fromFile(pem: String): Either[JwtError, PrivateKey] =
  JwtSigner.privateKey(pem, "EC") // a PKCS#8 "BEGIN PRIVATE KEY" file; "RSA" for an RSA key
```

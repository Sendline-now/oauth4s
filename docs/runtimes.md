# Runtimes

[← back to the README](../README.md) · [all guides](README.md)

Code that is written against `Effect[F]` does not know which runtime it runs on:

```scala
final class Billing[F[*]](client: OAuthClient[F])(using F: Effect[F]):
  private val tokens = TokenSource.clientCredentials(client, Scope.of("invoices:read"))

  def invoices(fetch: AccessToken => F[List[String]]): F[List[String]] =
    F.flatMap(tokens.accessToken)(fetch)
```

One import decides. On cats-effect:

```scala
import cats.effect.IO

import oauth4s.http.HttpClient
import oauth4s.http.jdk.JdkHttpClient

import oauth4s.runtime.cats.CatsInstances.given

given HttpClient[IO] = JdkHttpClient[IO]()

def billing(config: OAuthClientConfig): Billing[IO] = Billing(OAuthClient[IO](config))
```

* [The four runtimes and none](#the-four-runtimes-and-none)
* [ZIO](#zio)
* [Without an effect system](#without-an-effect-system)
* [A runtime of your own](#a-runtime-of-your-own)

## The four runtimes and none

| Module | Import | Effect |
| --- | --- | --- |
| `oauth4s-cats` | `oauth4s.runtime.cats.CatsInstances.given` | any `F` with `cats.effect.Async` |
| `oauth4s-zio` | `oauth4s.runtime.zio.ZioInstances.given` | `zio.Task` |
| `oauth4s-kyo` | `oauth4s.runtime.kyo.KyoInstances.given` | `KIO[A] = A < (Async & Abort[Throwable])` |
| `oauth4s-rapid` | `oauth4s.runtime.rapid.RapidInstances.given` | `rapid.Task` |
| `oauth4s-core` | nothing | `scala.util.Try`, on the calling thread |

## ZIO

The same service, with another module and another import:

```scala
import zio.Task

import oauth4s.http.HttpClient
import oauth4s.http.jdk.JdkHttpClient

import oauth4s.runtime.zio.ZioInstances.given

given HttpClient[Task] = JdkHttpClient[Task]()

def billing(config: OAuthClientConfig): Billing[Task] = Billing(OAuthClient[Task](config))
```

## Without an effect system

The effect is `Try`, and its instance is in `Effect`:

```scala
import scala.util.Try

import oauth4s.http.HttpClient
import oauth4s.http.jdk.JdkHttpClient

import oauth4s.Effect.given

given HttpClient[Try] = JdkHttpClient[Try]()

def token(config: OAuthClientConfig): Try[TokenResponse] =
  OAuthClient[Try](config).clientCredentials() // the request has happened by the time this returns
```

## A runtime of your own

`Effect[F]` is `bridge4s.AsyncEffect[F]`. The bridge4s guide
[Write an instance](https://github.com/Sendline-now/bridge4s/blob/main/docs/testing.md#write-an-instance) says what one
needs. Two members matter most here: `start`, which lets one token renewal serve everyone who waits for it, and `realTime`,
which token expiry is read from.

`fromCompletableFuture` has to carry on with a thread of the runtime, not with the one that completed the future. The
JDK HTTP client completes an answer on its selector thread, and whatever followed the call would run there.

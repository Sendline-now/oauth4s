# HTTP clients

[← back to the README](../README.md) · [all guides](README.md)

The client that sends the requests is a `given HttpClient[F]`. Use the one of the JDK, or the one your service already
has:

```scala
val jdk: HttpClient[IO] = JdkHttpClient[IO](timeout = 10.seconds)

def shared(client: JavaHttpClient): HttpClient[IO] = JdkHttpClient.from[IO](client) // one you configured: a proxy, an SSL context

def onHttp4s(client: Client[IO]): HttpClient[IO] = Http4sHttpClient(client) // ember, blaze, the JDK client — without FollowRedirect

def onSttp(backend: Backend[IO]): HttpClient[IO] = SttpHttpClient(backend) // any sttp client 4 backend
```

* [The modules](#the-modules)
* [What every client keeps to](#what-every-client-keeps-to)
* [Threads](#threads)
* [A client of your own](#a-client-of-your-own)

## The modules

| Module | Client |
| --- | --- |
| `oauth4s-http-jdk` | `java.net.http.HttpClient`, part of the JDK |
| `oauth4s-http4s` | any `org.http4s.client.Client[F]` |
| `oauth4s-sttp` | any sttp client 4 `Backend[F]` |

## What every client keeps to

What an OAuth client needs from a transport is the same for all three:

- **No redirects.** A token request that follows one hands the code and the secret to wherever it points. The JDK and
  sttp adapters see to it; a `java.net.http` client built to follow redirects is refused when it is wrapped. An http4s
  `Client` does not follow them unless you wrapped it in `FollowRedirect`, so do not.
- **A bounded answer.** A body over one mebibyte fails with `ResponseTooLargeException`; `maxBodyBytes` changes it.
- **A bounded wait.** Thirty seconds, `timeout` changes it. With the JDK and http4s it covers the exchange to the last
  byte. With sttp it covers the time to the response headers: for a server that stalls inside a body, put a timeout of
  your runtime around the call.

## Threads

The JDK client sends with `sendAsync` and waits through `Effect.fromCompletableFuture`. cats-effect, ZIO and Kyo
suspend the fiber without holding a thread; `Try`, rapid and ox block one, which on rapid and ox is a virtual thread.

`JdkHttpClient()` builds its client without a thread pool of its own. The answer is completed on the client's selector
thread and the runtime carries on from there on its own threads, so no code of yours runs on the selector. A client you
pass to `JdkHttpClient.from` keeps the executor you built it with.

## A client of your own

`HttpClient[F]` is one method, so a client the library has no module for, or a wrapper around one it has, is short:

```scala
final class Counted[F[*]](underlying: HttpClient[F], count: String => Unit)(using F: Effect[F]) extends HttpClient[F]:
  def send(request: HttpRequest): F[HttpResponse] =
    F.map(underlying.send(request)) { response =>
      count(s"${request.method.name} ${response.status}") // never the body: it carries the secret
      response
    }
```

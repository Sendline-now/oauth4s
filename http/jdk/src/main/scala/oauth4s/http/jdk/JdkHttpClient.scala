package oauth4s.http.jdk

import java.net.URI
import java.time.Duration
import java.nio.charset.StandardCharsets
import java.net.http.HttpClient.Redirect
import java.net.http.HttpRequest.{BodyPublisher, BodyPublishers}
import java.util.concurrent.{CompletableFuture, CompletionException, Executor, TimeUnit}
import java.net.http.{HttpClient as JavaHttpClient, HttpRequest as JavaHttpRequest, HttpResponse as JavaHttpResponse}

import scala.concurrent.duration.{FiniteDuration, SECONDS}

import oauth4s.Effect
import oauth4s.http.{HttpClient, HttpHeaders, HttpRequest, HttpResponse}

import scala.jdk.CollectionConverters.given

object JdkHttpClient:
  val DefaultTimeout: FiniteDuration = FiniteDuration(30, SECONDS)

  private val Inline: Executor = _.run()

  def apply[F[*]](timeout: FiniteDuration = DefaultTimeout, maxBodyBytes: Int = HttpClient.MaxBodyBytes)(using Effect[F]): HttpClient[F] =
    from(JavaHttpClient.newBuilder().connectTimeout(Duration.ofMillis(timeout.toMillis)).executor(Inline).build(), timeout, maxBodyBytes)

  def from[F[*]](client: JavaHttpClient, timeout: FiniteDuration = DefaultTimeout, maxBodyBytes: Int = HttpClient.MaxBodyBytes)(using
      F: Effect[F]
  ): HttpClient[F] =
    require(
      client.followRedirects == Redirect.NEVER,
      "a client that follows redirects would repeat codes and secrets to wherever it is sent — build it with Redirect.NEVER, the default of java.net.http",
    )

    new HttpClient[F]:
      def send(request: HttpRequest): F[HttpResponse] =
        F.map(F.fromCompletableFuture(exchanged(client, toJava(request, timeout), timeout, maxBodyBytes))) { response =>
          HttpResponse(response.statusCode(), headersOf(response), response.body())
        }
  end from

  private def exchanged(client: JavaHttpClient, request: JavaHttpRequest, timeout: FiniteDuration, limit: Int): CompletableFuture[JavaHttpResponse[String]] =
    val exchange = client.sendAsync(request, _ => LimitedBody(limit))
    val result   = CompletableFuture[JavaHttpResponse[String]]()

    exchange.whenComplete { (response, error) =>
      if error == null
      then result.complete(response): Unit
      else result.completeExceptionally(unwrapped(error)): Unit
    }: Unit

    result.orTimeout(timeout.toMillis, TimeUnit.MILLISECONDS).whenComplete { (_, error) =>
      if error != null then exchange.cancel(true): Unit
    }: Unit

    result
  end exchanged

  private def unwrapped(error: Throwable): Throwable =
    error match
      case wrapper: CompletionException if wrapper.getCause != null => wrapper.getCause
      case other                                                    => other

  private def toJava(request: HttpRequest, timeout: FiniteDuration): JavaHttpRequest =
    val body: BodyPublisher = request.body.fold(BodyPublishers.noBody())(text => BodyPublishers.ofString(text, StandardCharsets.UTF_8))
    val builder             = JavaHttpRequest.newBuilder(URI.create(request.url)).timeout(Duration.ofMillis(timeout.toMillis)).method(request.method.name, body)

    request.headers.toVector.foreach((name, value) => builder.header(name, value): Unit)
    builder.build()

  private def headersOf(response: JavaHttpResponse[String]): HttpHeaders =
    HttpHeaders.from(response.headers().map().asScala.toVector.flatMap((name, values) => values.asScala.map(name -> _)))

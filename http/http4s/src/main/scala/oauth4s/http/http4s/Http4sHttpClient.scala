package oauth4s.http.http4s

import java.nio.charset.StandardCharsets

import scala.concurrent.duration.FiniteDuration

import org.http4s.client.Client
import org.typelevel.ci.CIString
import cats.effect.kernel.Temporal
import org.http4s.{Header, Method, Request, Response, Uri}

import oauth4s.http.{HttpClient, HttpHeaders, HttpRequest, HttpResponse, ResponseTooLargeException}

import scala.concurrent.duration.given

object Http4sHttpClient:

  def apply[F[*]](client: Client[F], timeout: FiniteDuration = 30.seconds, maxBodyBytes: Int = HttpClient.MaxBodyBytes)(using
      F: Temporal[F]
  ): HttpClient[F] = new HttpClient[F]:
    def send(request: HttpRequest): F[HttpResponse] = F.timeoutAndForget(exchange(request), timeout)

    private def exchange(request: HttpRequest): F[HttpResponse] =
      F.flatMap(F.fromEither(toHttp4s[F](request))) { outgoing =>
        client.run(outgoing).use { response =>
          F.flatMap(response.body.take(maxBodyBytes + 1L).compile.to(Array)) { bytes =>
            if bytes.length > maxBodyBytes
            then F.raiseError(ResponseTooLargeException(maxBodyBytes))
            else F.pure(HttpResponse(response.status.code, headersOf(response), String(bytes, StandardCharsets.UTF_8)))
          }
        }
      }

  private def headersOf[F[*]](response: Response[F]): HttpHeaders =
    HttpHeaders.from(response.headers.headers.map(header => header.name.toString -> header.value))

  private def toHttp4s[F[*]](request: HttpRequest): Either[Throwable, Request[F]] =
    for
      method <- Method.fromString(request.method.name)
      uri    <- Uri.fromString(request.url)
    yield
      val headers = request.headers.toVector.map((name, value) => Header.Raw(CIString(name), value))
      val bare    = Request[F](method = method, uri = uri)

      request.body.fold(bare)(text => bare.withEntity(text)).putHeaders(headers)

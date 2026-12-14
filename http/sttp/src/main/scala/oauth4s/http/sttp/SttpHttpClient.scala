package oauth4s.http.sttp

import scala.concurrent.duration.{FiniteDuration, SECONDS}

import sttp.model.{Header, Method, Uri}
import sttp.client4.{asStringAlways, basicRequest, Backend, SttpClientException}

import oauth4s.http.{HttpClient, HttpHeaders, HttpRequest, HttpResponse}

object SttpHttpClient:
  val DefaultTimeout: FiniteDuration = FiniteDuration(30, SECONDS)

  def apply[F[*]](backend: Backend[F], timeout: FiniteDuration = DefaultTimeout, maxBodyBytes: Int = HttpClient.MaxBodyBytes): HttpClient[F] =
    val quiet = basicRequest.followRedirects(false).readTimeout(timeout).maxResponseBodyLength(maxBodyBytes.toLong).response(asStringAlways)

    new HttpClient[F]:
      def send(request: HttpRequest): F[HttpResponse] =
        val headers  = request.headers.toVector.map((name, value) => Header(name, value))
        val bare     = quiet.method(Method.unsafeApply(request.method.name), Uri.unsafeParse(request.url)).headers(headers*)
        val outgoing = request.body.fold(bare)(text => bare.body(text))
        val answered = backend.monad.map(outgoing.send(backend)) { response =>
          HttpResponse(response.code.code, HttpHeaders.from(response.headers.map(header => header.name -> header.value)), response.body)
        }

        backend.monad.handleError(answered) { case error: SttpClientException => backend.monad.error(error.getCause) }
      end send
  end apply

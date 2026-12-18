package oauth4s.benchmarks

import java.net.URI
import java.nio.charset.StandardCharsets
import java.net.{URLDecoder, URLEncoder}
import java.net.http.HttpResponse.BodyHandlers
import java.net.http.{HttpClient, HttpRequest}
import java.net.http.HttpRequest.BodyPublishers

import oauth4s.json.JsonCodec

object AuthorizationServer:
  val Issuer: String        = "http://127.0.0.1:8080/default"
  val TokenEndpoint: String = s"$Issuer/token"
  val ClientName: String    = "orders-service"
  val Secret: String        = "orders-service-secret"
  val Requested: String     = "read"
  val Callback: String      = "http://127.0.0.1/callback"

  def refreshToken(): String =
    val http      = HttpClient.newHttpClient()
    val authorize =
      s"$Issuer/authorize?${form("client_id" -> ClientName, "response_type" -> "code", "scope" -> Requested, "state" -> "bench", "redirect_uri" -> Callback)}"
    val redirect  = http.send(HttpRequest.newBuilder(URI.create(authorize)).build(), BodyHandlers.discarding())
    val location  = redirect.headers().firstValue("location").orElseThrow(() => IllegalStateException(s"the server did not redirect: ${redirect.statusCode()}"))
    val code      = URI.create(location).getRawQuery.split('&').collectFirst { case s"code=$value" => URLDecoder.decode(value, StandardCharsets.UTF_8) }.get
    val body      = form("grant_type" -> "authorization_code", "code" -> code, "redirect_uri" -> Callback, "client_id" -> ClientName, "client_secret" -> Secret)
    val exchange  = HttpRequest.newBuilder(URI.create(TokenEndpoint)).header("Content-Type", "application/x-www-form-urlencoded").POST(BodyPublishers.ofString(body))
    val tokens    = http.send(exchange.build(), BodyHandlers.ofString()).body()

    JsonCodec.native.parse(tokens).toOption.flatMap(_.string("refresh_token")).getOrElse(throw IllegalStateException(s"no refresh token in $tokens"))
  end refreshToken

  private def form(fields: (String, String)*): String =
    fields.map((name, value) => s"$name=${URLEncoder.encode(value, StandardCharsets.UTF_8)}").mkString("&")

package oauth4s.http

import scala.annotation.targetName

import oauth4s.internal.Printable

enum HttpMethod(val name: String):
  case Get  extends HttpMethod("GET")
  case Post extends HttpMethod("POST")

final case class HttpHeaders(toVector: Vector[(String, String)]):
  def get(name: String): Option[String]             = toVector.collectFirst { case (key, value) if key.equalsIgnoreCase(name) => value }
  def all(name: String): Vector[String]             = toVector.collect { case (key, value) if key.equalsIgnoreCase(name) => value }
  def add(name: String, value: String): HttpHeaders = HttpHeaders(toVector :+ (name -> value))

  @targetName("concat")
  def ++(other: HttpHeaders): HttpHeaders = HttpHeaders(toVector ++ other.toVector)

  override def toString: String = s"HttpHeaders(${toVector.map(_._1).mkString(", ")})"

object HttpHeaders:
  val empty: HttpHeaders = HttpHeaders(Vector.empty)

  def of(values: (String, String)*): HttpHeaders = HttpHeaders(values.toVector)

  def from(values: Iterable[(String, String)]): HttpHeaders = HttpHeaders(values.toVector)

final class HttpRequest private (
    val method: HttpMethod,
    val url: String,
    val headers: HttpHeaders,
    val body: Option[String],
):
  def header(name: String): Option[String] = headers.get(name)

  def withMethod(value: HttpMethod): HttpRequest = copy(method = value)

  def withUrl(value: String): HttpRequest = copy(url = value)

  def withHeaders(value: HttpHeaders): HttpRequest = copy(headers = value)

  def withHeader(name: String, value: String): HttpRequest = copy(headers = headers.add(name, value))

  def withBody(value: Option[String]): HttpRequest = copy(body = value)

  override def equals(other: Any): Boolean =
    other match
      case that: HttpRequest => method == that.method && url == that.url && headers == that.headers && body == that.body
      case _                 => false

  override def hashCode: Int = Vector[Any](method, url, headers, body).hashCode

  override def toString: String = s"HttpRequest(${method.name} ${Printable.url(url)})"

  private def copy(
      method: HttpMethod = method,
      url: String = url,
      headers: HttpHeaders = headers,
      body: Option[String] = body,
  ): HttpRequest =
    new HttpRequest(
      method = method,
      url = url,
      headers = headers,
      body = body,
    )

object HttpRequest:
  def apply(method: HttpMethod, url: String): HttpRequest = new HttpRequest(method, url, HttpHeaders.empty, None)

  def get(url: String, headers: (String, String)*): HttpRequest = HttpRequest(HttpMethod.Get, url).withHeaders(HttpHeaders.of(headers*))

  def post(url: String, body: String, headers: (String, String)*): HttpRequest =
    HttpRequest(HttpMethod.Post, url).withHeaders(HttpHeaders.of(headers*)).withBody(Some(body))

final case class HttpResponse(status: Int, headers: HttpHeaders, body: String):
  def isSuccess: Boolean                   = status >= 200 && status < 300
  def header(name: String): Option[String] = headers.get(name)
  override def toString: String            = s"HttpResponse($status)"

object HttpResponse:
  def of(status: Int, body: String, headers: (String, String)*): HttpResponse = HttpResponse(status, HttpHeaders.of(headers*), body)

  def json(body: String, status: Int = 200): HttpResponse = of(status, body, "Content-Type" -> "application/json")

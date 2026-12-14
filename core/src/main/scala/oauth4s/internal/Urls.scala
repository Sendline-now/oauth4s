package oauth4s.internal

import java.nio.charset.StandardCharsets
import java.net.{URI, URISyntaxException, URLDecoder, URLEncoder}

import oauth4s.{Issuer, OAuthError}

private[oauth4s] object Urls:
  private val Hex = "0123456789ABCDEF"

  final case class Form(parameters: Vector[(String, String)], undecodable: Vector[String])

  def literal[A](parsed: Either[OAuthError, A]): A = parsed.fold(error => throw IllegalArgumentException(error.message), value => value)

  def secure(raw: String): Either[OAuthError, String] =
    parse(raw).flatMap { uri =>
      val scheme = Option(uri.getScheme).map(_.toLowerCase)
      val host   = Option(uri.getHost).map(_.toLowerCase)

      if host.isEmpty
      then Left(OAuthError.InvalidUrl(raw, "it must be an absolute URL"))
      else if uri.getRawFragment != null
      then Left(OAuthError.InvalidUrl(raw, "it must not have a fragment"))
      else if uri.getRawUserInfo != null
      then Left(OAuthError.InvalidUrl(raw, "it must not carry credentials"))
      else if scheme.contains("https") || (scheme.contains("http") && host.exists(isLoopback))
      then Right(raw.trim)
      else Left(OAuthError.InvalidUrl(raw, "it must use https, or http on a loopback address"))
    }

  def issuer(raw: String): Either[OAuthError, String] =
    secure(raw).flatMap { value =>
      if value.contains('?')
      then Left(OAuthError.InvalidUrl(raw, "an issuer must not have a query"))
      else Right(value)
    }

  def redirect(raw: String): Either[OAuthError, String] =
    parse(raw).flatMap { uri =>
      if uri.getScheme == null
      then Left(OAuthError.InvalidUrl(raw, "a redirect URI must be absolute"))
      else if uri.getRawFragment != null
      then Left(OAuthError.InvalidUrl(raw, "it must not have a fragment"))
      else Right(raw.trim)
    }

  def wellKnown(issuer: Issuer, document: String, inserted: Boolean): String =
    val uri  = URI(issuer.value)
    val path = Option(uri.getRawPath).fold("")(_.stripSuffix("/"))
    val root = s"${uri.getScheme}://${uri.getRawAuthority}"

    if inserted
    then s"$root/.well-known/$document$path"
    else s"$root$path/.well-known/$document"

  def encode(value: String): String =
    val bytes = value.getBytes(StandardCharsets.UTF_8)
    val out   = StringBuilder(bytes.length * 3)

    bytes.foreach { byte =>
      val char = (byte & 0xff).toChar

      if byte >= 0 && Secrets.isUnreserved(char)
      then out += char
      else
        out += '%'
        out += Hex.charAt((byte >> 4) & 0x0f)
        out += Hex.charAt(byte & 0x0f)
    }

    out.result()
  end encode

  def withQuery(url: String, parameters: Iterable[(String, String)]): String =
    val query = parameters.map((name, value) => s"${encode(name)}=${encode(value)}").mkString("&")

    if query.isEmpty then url
    else if url.contains('?') then s"$url&$query"
    else s"$url?$query"

  def queryOf(url: String): Form =
    val withoutFragment = url.takeWhile(_ != '#')
    val separator       = withoutFragment.indexOf('?')

    if separator < 0
    then Form(Vector.empty, Vector.empty)
    else form(withoutFragment.substring(separator + 1))

  def form(body: String): Form =
    val decoded    = Vector.newBuilder[(String, String)]
    val unreadable = Vector.newBuilder[String]

    body.split('&').iterator.filter(_.nonEmpty).foreach { pair =>
      val (rawName, rawValue) = pair.indexOf('=') match
        case -1        => (pair, "")
        case separator => (pair.substring(0, separator), pair.substring(separator + 1))

      (decode(rawName), decode(rawValue)) match
        case (Some(name), Some(value)) => decoded += name -> value
        case (Some(name), None)        => unreadable += name
        case _                         => unreadable += rawName
    }

    Form(decoded.result(), unreadable.result())
  end form

  def formEncode(fields: Iterable[(String, String)]): String =
    fields.map((name, value) => s"${formValue(name)}=${formValue(value)}").mkString("&")

  def formValue(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)

  private def decode(value: String): Option[String] =
    try Some(URLDecoder.decode(value, StandardCharsets.UTF_8))
    catch case _: IllegalArgumentException => None

  private def parse(raw: String): Either[OAuthError, URI] =
    try Right(URI(raw.trim))
    catch case _: URISyntaxException => Left(OAuthError.InvalidUrl(raw, "it is not a valid URL"))

  private def isLoopback(host: String): Boolean =
    host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host.endsWith(".localhost")

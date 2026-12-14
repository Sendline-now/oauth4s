package oauth4s.internal

import java.time.Instant

import scala.util.Try
import scala.concurrent.duration.{FiniteDuration, MILLISECONDS, NANOSECONDS}

import oauth4s.json.Json
import oauth4s.{Endpoint, OAuthError, Scope}

private[oauth4s] object Fields:
  private val MaxDigits    = 64
  private val MaxSeconds   = BigDecimal(FiniteDuration(Long.MaxValue, NANOSECONDS).toSeconds)
  private val FirstInstant = BigDecimal(Instant.parse("0001-01-01T00:00:00Z").getEpochSecond)
  private val LastInstant  = BigDecimal(Instant.parse("9999-12-31T23:59:59Z").getEpochSecond)

  def required(json: Json, name: String): Either[OAuthError, String] =
    json.field(name) match
      case None        => Left(OAuthError.MissingField(name))
      case Some(value) => value.asString.filter(_.nonEmpty).toRight(OAuthError.MalformedResponse(s"'$name' is not a non-empty string"))

  def optional(json: Json, name: String): Option[String] = json.string(name).filter(_.nonEmpty)

  def text(json: Json, name: String): Either[OAuthError, Option[String]] =
    present(json, name) match
      case None                  => Right(None)
      case Some(Json.Str(value)) => Right(Some(value).filter(_.nonEmpty))
      case Some(_)               => Left(OAuthError.MalformedResponse(s"'$name' is not a string"))

  def scope(json: Json, separator: String): Either[OAuthError, Option[Scope]] =
    present(json, "scope") match
      case None                                                         => Right(None)
      case Some(Json.Str(value))                                        => Right(Some(Scope.parse(value, separator)).filter(_.nonEmpty))
      case Some(Json.Arr(values)) if values.forall(_.asString.nonEmpty) => Right(Some(Scope.of(values.flatMap(_.asString)*)).filter(_.nonEmpty))
      case Some(_)                                                      => Left(OAuthError.MalformedResponse("'scope' is not a string"))

  def seconds(json: Json, name: String): Either[OAuthError, Option[FiniteDuration]] =
    present(json, name) match
      case None        => Right(None)
      case Some(value) =>
        number(value).filter(seconds => seconds >= 0 && seconds <= MaxSeconds) match
          case Some(seconds) => Right(Some(FiniteDuration((seconds * 1000).toLong, MILLISECONDS)))
          case None          => Left(OAuthError.MalformedResponse(s"'$name' is not a non-negative number of seconds"))

  def instant(json: Json, name: String): Either[OAuthError, Option[Instant]] =
    present(json, name) match
      case None        => Right(None)
      case Some(value) => pointInTime(value).map(Some(_)).toRight(OAuthError.MalformedResponse(s"'$name' is not a point in time"))

  def pointInTime(value: Json): Option[Instant] =
    number(value).filter(seconds => seconds >= FirstInstant && seconds <= LastInstant).map { seconds =>
      val whole = seconds.setScale(0, BigDecimal.RoundingMode.FLOOR)

      Instant.ofEpochSecond(whole.toLong, ((seconds - whole) * 1000000000).toLong)
    }

  def decimal(instant: Instant): Json =
    val exact = java.math.BigDecimal.valueOf(instant.getEpochSecond).add(java.math.BigDecimal.valueOf(instant.getNano.toLong, 9))

    plain(exact)

  def decimal(duration: FiniteDuration): Json = plain(java.math.BigDecimal.valueOf(duration.toMillis, 3))

  def endpoint(json: Json, name: String): Either[OAuthError, Option[Endpoint]] =
    text(json, name).flatMap {
      case None        => Right(None)
      case Some(value) => Endpoint.parse(value).map(Some(_))
    }

  def stringOrStrings(json: Json, name: String): Vector[String] =
    json.field(name) match
      case Some(Json.Str(value))  => Vector(value)
      case Some(Json.Arr(values)) => values.flatMap(_.asString)
      case _                      => Vector.empty

  def flag(json: Json, name: String): Option[Boolean] = json.boolean(name).orElse(json.string(name).flatMap(_.toBooleanOption))

  private def present(json: Json, name: String): Option[Json] = json.field(name).filter(_ != Json.Null)

  private def plain(value: java.math.BigDecimal): Json =
    val stripped = value.stripTrailingZeros

    if stripped.scale < 0
    then Json.Num(BigDecimal(stripped.setScale(0)))
    else Json.Num(BigDecimal(stripped))

  private def number(value: Json): Option[BigDecimal] =
    value.asDecimal.orElse(value.asString.flatMap(text => Try(BigDecimal(text.trim)).toOption)).filter(read => read.scale.abs <= MaxDigits && read.precision <= MaxDigits)

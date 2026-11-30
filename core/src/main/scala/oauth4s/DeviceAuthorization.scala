package oauth4s

import java.time.Instant

import scala.concurrent.duration.{FiniteDuration, SECONDS}

import oauth4s.json.Json
import oauth4s.internal.Fields

final class DeviceAuthorization private (
    val deviceCode: DeviceCode,
    val userCode: UserCode,
    val verificationUri: String,
    val verificationUriComplete: Option[String],
    val expiresIn: FiniteDuration,
    val interval: FiniteDuration,
    val issuedAt: Instant,
    val raw: Json,
):
  def expiresAt: Instant = issuedAt.plusMillis(expiresIn.toMillis)

  def withDeviceCode(value: DeviceCode): DeviceAuthorization = copy(deviceCode = value)

  def withUserCode(value: UserCode): DeviceAuthorization = copy(userCode = value)

  def withVerificationUri(value: String): DeviceAuthorization = copy(verificationUri = value)

  def withVerificationUriComplete(value: Option[String]): DeviceAuthorization = copy(verificationUriComplete = value)

  def withExpiresIn(value: FiniteDuration): DeviceAuthorization = copy(expiresIn = value)

  def withInterval(value: FiniteDuration): DeviceAuthorization = copy(interval = value)

  def withIssuedAt(value: Instant): DeviceAuthorization = copy(issuedAt = value)

  def withRaw(value: Json): DeviceAuthorization = copy(raw = value)

  override def equals(other: Any): Boolean =
    other match
      case that: DeviceAuthorization => fields == that.fields
      case _                         => false

  override def hashCode: Int = fields.hashCode

  override def toString: String =
    s"DeviceAuthorization(verificationUri = $verificationUri, expiresIn = $expiresIn, interval = $interval, issuedAt = $issuedAt)"

  private def fields: Vector[Any] = Vector[Any](deviceCode, userCode, verificationUri, verificationUriComplete, expiresIn, interval, issuedAt, raw)

  private def copy(
      deviceCode: DeviceCode = deviceCode,
      userCode: UserCode = userCode,
      verificationUri: String = verificationUri,
      verificationUriComplete: Option[String] = verificationUriComplete,
      expiresIn: FiniteDuration = expiresIn,
      interval: FiniteDuration = interval,
      issuedAt: Instant = issuedAt,
      raw: Json = raw,
  ): DeviceAuthorization =
    new DeviceAuthorization(
      deviceCode = deviceCode,
      userCode = userCode,
      verificationUri = verificationUri,
      verificationUriComplete = verificationUriComplete,
      expiresIn = expiresIn,
      interval = interval,
      issuedAt = issuedAt,
      raw = raw,
    )

object DeviceAuthorization:
  val DefaultInterval: FiniteDuration = FiniteDuration(5, SECONDS)
  val DefaultLifetime: FiniteDuration = FiniteDuration(600, SECONDS)

  def apply(deviceCode: DeviceCode, userCode: UserCode, verificationUri: String, issuedAt: Instant): DeviceAuthorization =
    new DeviceAuthorization(
      deviceCode = deviceCode,
      userCode = userCode,
      verificationUri = verificationUri,
      verificationUriComplete = None,
      expiresIn = DefaultLifetime,
      interval = DefaultInterval,
      issuedAt = issuedAt,
      raw = Json.empty,
    )

  def fromJson(json: Json, issuedAt: Instant): Either[OAuthError, DeviceAuthorization] =
    for
      deviceCode <- Fields.required(json, "device_code")
      userCode   <- Fields.required(json, "user_code")
      uri        <- Fields.optional(json, "verification_uri").orElse(Fields.optional(json, "verification_url")).toRight(OAuthError.MissingField("verification_uri"))
      expiresIn  <- Fields.seconds(json, "expires_in")
      interval   <- Fields.seconds(json, "interval")
    yield new DeviceAuthorization(
      deviceCode = DeviceCode(deviceCode),
      userCode = UserCode(userCode),
      verificationUri = uri,
      verificationUriComplete = Fields.optional(json, "verification_uri_complete"),
      expiresIn = expiresIn.getOrElse(DefaultLifetime),
      interval = interval.filter(_.toMillis > 0).getOrElse(DefaultInterval),
      issuedAt = issuedAt,
      raw = json,
    )

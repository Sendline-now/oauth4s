package oauth4s

import java.time.Instant
import javax.crypto.Cipher
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}

import scala.concurrent.duration.{FiniteDuration, MINUTES}

import oauth4s.json.{Json, JsonCodec}
import oauth4s.internal.{Base64Url, Requests, Secrets}

final class FlowSeal private (key: SecretKeySpec, val lifetime: FiniteDuration):

  def withLifetime(value: FiniteDuration): FlowSeal = new FlowSeal(key, value)

  def seal[F[*]](flow: AuthorizationFlow)(using F: Effect[F]): F[String] =
    F.map(F.realTime) { now =>
      val expiry  = FlowSeal.Expiry -> Json.num(now.plusMillis(lifetime.toMillis).toEpochMilli)
      val content = Json.Obj(expiry +: flow.toFields.toVector.map((name, value) => name -> Json.str(value)))
      val nonce   = Secrets.bytes(FlowSeal.NonceBytes)
      val body    = cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(JsonCodec.native.render(content).getBytes(StandardCharsets.UTF_8))

      Base64Url.encode(FlowSeal.Version +: (nonce ++ body))
    }

  def open[F[*]](text: String)(using F: Effect[F]): F[AuthorizationFlow] =
    F.flatMap(F.realTime)(now => Requests.lift(opened(text, now)))

  override def toString: String = s"FlowSeal(lifetime = $lifetime)"

  private def opened(text: String, now: Instant): Either[OAuthError, AuthorizationFlow] =
    for
      bytes   <- Base64Url.decodeUnpadded(text).filter(read => read.length > FlowSeal.NonceBytes && read.head == FlowSeal.Version).toRight(FlowSeal.Foreign)
      content <- decrypted(bytes)
      json    <- JsonCodec.native.parse(content).left.map(_ => FlowSeal.Foreign)
      _       <- Either.cond(json.long(FlowSeal.Expiry).exists(now.toEpochMilli < _), (), FlowSeal.Late)
      flow    <- AuthorizationFlow.fromFields(json.asObject.toVector.flatten.flatMap((name, value) => value.asString.map(name -> _)).toMap)
    yield flow

  private def decrypted(bytes: Array[Byte]): Either[OAuthError, String] =
    val (nonce, body) = bytes.drop(1).splitAt(FlowSeal.NonceBytes)

    try Right(String(cipher(Cipher.DECRYPT_MODE, nonce).doFinal(body), StandardCharsets.UTF_8))
    catch case _: GeneralSecurityException => Left(FlowSeal.Foreign)
  end decrypted

  private def cipher(mode: Int, nonce: Array[Byte]): Cipher =
    val instance = Cipher.getInstance("AES/GCM/NoPadding")
    instance.init(mode, key, GCMParameterSpec(FlowSeal.TagBits, nonce))
    instance.updateAAD(Array(FlowSeal.Version))
    instance

object FlowSeal:
  val KeyBytes: Int                   = 32
  val DefaultLifetime: FiniteDuration = FiniteDuration(10, MINUTES)

  private val Version: Byte = 1
  private val NonceBytes    = 12
  private val TagBits       = 128
  private val Expiry        = "expires_at"
  private val Foreign       = OAuthError.InvalidFlow("it was not sealed with this key, or it was changed since")
  private val Late          = OAuthError.InvalidFlow("it was started too long ago")

  def apply(key: String): FlowSeal =
    parse(key).getOrElse(throw IllegalArgumentException(s"the key of a seal is $KeyBytes random bytes in base64url — make one with FlowSeal.generateKey"))

  def parse(key: String): Option[FlowSeal] =
    Base64Url.decode(key).filter(_.length == KeyBytes).map(bytes => new FlowSeal(SecretKeySpec(bytes, "AES"), DefaultLifetime))

  def generateKey[F[*]](using F: Effect[F]): F[String] = F.delay(Secrets.token(KeyBytes))

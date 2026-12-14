package oauth4s.internal

import java.security.{MessageDigest, SecureRandom}
import java.nio.charset.StandardCharsets

private[oauth4s] object Secrets:
  val StateBytes: Int    = 32
  val NonceBytes: Int    = 16
  val VerifierBytes: Int = 32

  private val random = SecureRandom()

  def bytes(count: Int): Array[Byte] =
    val buffer = new Array[Byte](count)
    random.nextBytes(buffer)
    buffer

  def token(count: Int): String = Base64Url.encode(bytes(count))

  def same(expected: String, received: String): Boolean =
    MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), received.getBytes(StandardCharsets.UTF_8))

  def isUnreserved(char: Char): Boolean =
    (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' || char == '.' || char == '_' || char == '~'

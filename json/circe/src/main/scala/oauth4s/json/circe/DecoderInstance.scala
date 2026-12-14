package oauth4s.json.circe

import io.circe.DecodingFailure.Reason
import io.circe.{CursorOp, Decoder, DecodingFailure}

import oauth4s.json.{JsonDecoder, JsonError}

trait DecoderInstance:

  given fromCirceDecoder: [A] => (decoder: Decoder[A]) => JsonDecoder[A] =
    json => decoder.decodeJson(toCirce(json)).left.map(failure => JsonError.Custom(s"${reasonOf(failure)} at '${CursorOp.opsToPath(failure.history)}'"))

  private def reasonOf(failure: DecodingFailure): String =
    failure.reason match
      case Reason.WrongTypeExpectation(expected, _) => s"expected $expected"
      case Reason.MissingField                      => "missing field"
      case Reason.CustomReason(message)             => message

package oauth4s.json.circe

import io.circe.parser
import io.circe.ParsingFailure
import org.typelevel.jawn.ParseException

import oauth4s.json.{Json, JsonCodec, JsonError}

trait CodecInstance:

  given circeCodec: JsonCodec = new JsonCodec:
    def parse(text: String): Either[JsonError, Json] =
      parser.parse(text) match
        case Right(parsed)                                  => Right(fromCirce(parsed))
        case Left(ParsingFailure(_, error: ParseException)) => Left(JsonError.Malformed("it is not valid JSON", error.index))
        case Left(_)                                        => Left(JsonError.Malformed("it is not valid JSON", 0))

    def render(json: Json): String = toCirce(json).noSpaces

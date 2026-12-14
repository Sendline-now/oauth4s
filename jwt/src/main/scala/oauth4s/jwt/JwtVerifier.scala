package oauth4s.jwt

import java.time.Instant
import java.nio.charset.StandardCharsets

import oauth4s.Effect
import oauth4s.json.JsonCodec
import oauth4s.jwt.internal.Signatures

object JwtVerifier:

  def verify(token: String, keys: Jwks, validation: JwtValidation, now: Instant)(using JsonCodec): Either[JwtError, Jwt] =
    acceptable(token, validation).flatMap((jwt, algorithm) => verified(jwt, algorithm, keys, validation, now))

  def verify[F[*]](token: String, keys: JwksSource[F], validation: JwtValidation)(using F: Effect[F], codec: JsonCodec): F[Jwt] =
    F.flatMap(F.suspend(lift(acceptable(token, validation)))) { (jwt, algorithm) =>
      def attempt(source: F[Jwks]): F[Either[JwtError, Jwt]] =
        F.flatMap(source)(current => F.map(F.realTime)(now => verified(jwt, algorithm, current, validation, now)))

      F.flatMap(attempt(keys.keys)) {
        case Left(JwtError.UnknownKey(_)) => F.flatMap(attempt(keys.refreshed))(lift)
        case other                        => lift(other)
      }
    }
  end verify

  private def lift[F[*], A](result: Either[JwtError, A])(using F: Effect[F]): F[A] =
    result.fold(error => F.raiseError(error.toThrowable), F.pure)

  private def acceptable(token: String, validation: JwtValidation)(using JsonCodec): Either[JwtError, (UnverifiedJwt, JwsAlgorithm)] =
    for
      jwt       <- UnverifiedJwt.parse(token)
      algorithm <- JwsAlgorithm.parse(jwt.header.algorithm).toRight(JwtError.UnsupportedAlgorithm(jwt.header.algorithm))
      _         <- Either.cond(validation.algorithms.contains(algorithm), (), JwtError.AlgorithmNotAllowed(algorithm))
      _         <- jwt.header.raw.field("crit").map(_ => JwtError.UnsupportedCritical(jwt.header.raw.strings("crit"))).toLeft(())
      _         <- validation.typed(jwt.header)
    yield (jwt, algorithm)

  private def verified(jwt: UnverifiedJwt, algorithm: JwsAlgorithm, keys: Jwks, validation: JwtValidation, now: Instant): Either[JwtError, Jwt] =
    for
      _ <- signed(jwt, algorithm, keys)
      _ <- validation.accepts(jwt.claims, now)
    yield new Jwt(jwt.header, jwt.claims)

  private def signed(jwt: UnverifiedJwt, algorithm: JwsAlgorithm, keys: Jwks): Either[JwtError, Unit] =
    val known      = keys.candidates(jwt.header.keyId, algorithm)
    val candidates = known.filter(_.serves(jwt.claims))

    if known.isEmpty
    then Left(JwtError.UnknownKey(jwt.header.keyId))
    else if candidates.isEmpty
    then Left(JwtError.InvalidKey("it signs for another issuer"))
    else
      val input   = jwt.signingInput.getBytes(StandardCharsets.US_ASCII)
      val results = candidates.map(key => key.compiled(algorithm).map(Signatures.verify(algorithm, _, input, jwt.signature)))

      if results.contains(Right(true))
      then Right(())
      else if results.forall(_.isLeft)
      then results.head.map(_ => ())
      else Left(JwtError.InvalidSignature)
  end signed

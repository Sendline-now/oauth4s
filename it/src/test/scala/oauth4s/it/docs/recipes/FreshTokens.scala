package oauth4s.it.docs.recipes.fresh

import cats.effect.IO

import oauth4s.{AccessToken, TokenSource}

def withToken[A](tokens: TokenSource[IO])(call: AccessToken => IO[Either[Int, A]]): IO[A] =
  tokens.accessToken.flatMap { token =>
    call(token).flatMap {
      case Left(401) => tokens.invalidate(token) >> tokens.accessToken.flatMap(call) // revoked early: one more try
      case answer    => IO.pure(answer)
    }
  }
    .flatMap(answer => IO.fromEither(answer.left.map(status => IllegalStateException(s"the API answered HTTP $status"))))

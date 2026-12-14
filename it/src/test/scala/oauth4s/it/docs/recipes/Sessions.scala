package oauth4s.it.docs.recipes.sessions

import cats.effect.{IO, Ref}
import io.circe.syntax.*
import io.circe.parser.decode

import oauth4s.{AccessToken, OAuthClient, TokenResponse, TokenSource}

import oauth4s.json.circe.CirceInstances.given
import oauth4s.runtime.cats.CatsInstances.given

final class Sessions(
    client: OAuthClient[IO],
    load: String => IO[Option[String]],
    save: (String, String) => IO[Unit],
    sources: Ref[IO, Map[String, TokenSource[IO]]],
):

  def signedIn(user: String, tokens: TokenResponse): IO[Unit] =
    save(user, tokens.asJson.noSpaces) >> sources.update(_ - user)

  def accessToken(user: String): IO[Option[AccessToken]] =
    sources.get.map(_.get(user)).flatMap {
      case Some(source) => source.accessToken.map(Some(_))
      case None         =>
        load(user).flatMap {
          case None       => IO.none
          case Some(text) => IO.fromEither(decode[TokenResponse](text)).flatMap(opened(user, _)).flatMap(_.accessToken).map(Some(_))
        }
    }

  private def opened(user: String, stored: TokenResponse): IO[TokenSource[IO]] =
    val source = TokenSource.persisted(client, stored)(renewed => save(user, renewed.asJson.noSpaces))

    sources.modify(open => open.get(user).fold((open.updated(user, source), source))(first => (open, first)))

object Sessions:
  def of(client: OAuthClient[IO], load: String => IO[Option[String]], save: (String, String) => IO[Unit]): IO[Sessions] =
    Ref.of[IO, Map[String, TokenSource[IO]]](Map.empty).map(Sessions(client, load, save, _))

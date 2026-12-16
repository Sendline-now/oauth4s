package oauth4s.it.docs.firstrun

import cats.effect.{IO, IOApp, Resource}

import oauth4s.*
import oauth4s.http.HttpClient
import oauth4s.oidc.OidcClient
import oauth4s.http.jdk.JdkHttpClient
import oauth4s.testkit.FakeAuthorizationServer

import oauth4s.runtime.cats.CatsInstances.given

object Main extends IOApp.Simple:
  private given HttpClient[IO] = JdkHttpClient[IO]()

  private val server   = Resource.make(IO(FakeAuthorizationServer.start()))(server => IO(server.close()))
  private val redirect = RedirectUri("http://127.0.0.1/callback")

  def run: IO[Unit] =
    server.use { server =>
      for
        client <- OidcClient.discover[IO](server.issuer, server.clientId, ClientAuthentication.SecretBasic(server.clientSecret))
        flow   <- client.authorize(redirect, AuthorizationOptions.scoped("email"))
        landed  = server.approve(flow.url) // stands for the browser and the user who says yes
        tokens <- client.complete(flow, AuthorizationCallback.fromUrl(landed))
        user   <- client.userInfo(tokens)
        _      <- IO.println(s"${user.subject} signed in as ${user.email.getOrElse("nobody")}")
      yield ()
    }

package oauth4s.it

import java.time.Instant

import cats.syntax.all.*
import cats.effect.{IO, Ref}
import org.scalatest.BeforeAndAfterAll
import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

import oauth4s.*
import oauth4s.json.Json
import oauth4s.it.docs.tour
import oauth4s.providers.Provider
import oauth4s.http.jdk.JdkHttpClient
import oauth4s.http.{HttpClient, HttpResponse}
import oauth4s.it.docs.firstrun.Main as FirstRun
import oauth4s.it.docs.recipes.signin.SignIn
import oauth4s.it.docs.recipes.fresh.withToken
import oauth4s.it.docs.recipes.sessions.Sessions
import oauth4s.oidc.{Identity, OidcClient}
import oauth4s.it.docs.testing.{EndToEnd, Scripted}
import oauth4s.it.docs.recipes.guard.{Guard, Refusal}
import oauth4s.testkit.{FakeAuthorizationServer, StubHttpClient, TestIssuer}

import cats.effect.unsafe.implicits.global
import oauth4s.runtime.cats.CatsInstances.given

final class RecipesItSpec extends AnyWordSpec, Matchers, BeforeAndAfterAll:
  private val server   = FakeAuthorizationServer.start()
  private val redirect = RedirectUri("http://127.0.0.1/callback")

  private given HttpClient[IO] = JdkHttpClient[IO]()

  override protected def afterAll(): Unit = server.close()

  private def oauth: OAuthClient[IO] =
    OAuthClient[IO](OAuthClientConfig(server.clientId, ClientAuthentication.SecretBasic(server.clientSecret), server.endpoints))

  "the testing examples" should {
    "show the form a scripted client was asked with, and sign a user in against the fake server" in {
      (Scripted.asked.unsafeRunSync(), EndToEnd(server).signIn.unsafeRunSync().subject) shouldBe (
        Map("grant_type" -> "client_credentials", "scope" -> "read", "client_id" -> "client-1"),
        "user-1",
      )
    }
  }

  "the first run and the tour" should {
    "sign a user in against the fake server, and answer a refusal with its message" in {
      val program =
        for
          _       <- FirstRun.run
          oidc    <- OidcClient.discover[IO](server.issuer, server.clientId, ClientAuthentication.SecretBasic(server.clientSecret))
          subject <- tour.signedIn(server, oidc, redirect)
          refused <- tour.answer(IO.raiseError(OAuthError.StateMismatch.toThrowable))
        yield (subject, refused)

      program.unsafeRunSync() shouldBe ("user-1", OAuthError.StateMismatch.message)
    }
  }

  "the sign-in recipe" should {
    "finish a flow only in the browser it was started in, and bring the user back to where they were" in {
      val program =
        for
          key               <- FlowSeal.generateKey[IO]
          oidc              <- OidcClient.discover[IO](server.issuer, server.clientId, ClientAuthentication.SecretBasic(server.clientSecret))
          signIn             = SignIn(Provider.oidc("example", oidc), redirect, FlowSeal(key))
          (url, cookie)     <- signIn.begin("/settings")
          (_, other)        <- signIn.begin("/")
          landed             = AuthorizationCallback.fromUrl(server.approve(url))
          stranger          <- signIn.finish(Some(other), landed).attempt
          stateless         <- signIn.finish(None, landed).attempt
          forged            <- signIn.finish(Some(cookie.reverse), landed).attempt
          (login, returned) <- signIn.finish(Some(cookie), landed)
        yield (login.identity, login.profile.email, returned, List(stranger, stateless, forged).map(_.left.map(_.getMessage)))

      program.unsafeRunSync() shouldBe (
        Identity(server.issuer.value, "user-1"),
        Some("user@example.com"),
        "/settings",
        List(
          Left("the callback does not carry the state this flow was started with"),
          Left("no sign-in was started in this browser"),
          Left("the stored flow cannot be used: it was not sealed with this key, or it was changed since"),
        ),
      )
    }
  }

  "the fresh token recipe" should {
    "ask for a new token and try once more when the API answers 401, and give up on anything else" in {
      val program =
        for
          calls  <- Ref.of[IO, List[String]](Nil)
          tokens  = TokenSource.clientCredentials(oauth, Scope.of("read"))
          answer <- withToken(tokens)(token => calls.modify(seen => (seen :+ token.value, if seen.isEmpty then Left(401) else Right(seen.size))))
          seen   <- calls.get
          failed <- withToken(tokens)(_ => IO.pure(Left(503): Either[Int, Int])).attempt
        yield (answer, seen.size, seen.distinct.size, failed.left.map(_.getMessage))

      program.unsafeRunSync() shouldBe (1, 2, 2, Left("the API answered HTTP 503"))
    }
  }

  "the guard recipe" should {
    "let an access token through that is granted the scope, and tell a bad token from a missing scope and from missing keys" in {
      val api    = "https://api.example.com"
      val app    = ClientId("client-1")
      val issuer = TestIssuer(Issuer("https://auth.example.com"))
      val stub   = StubHttpClient.routes[IO]("https://auth.example.com/jwks" -> HttpResponse.json(issuer.jwksJson.render))
      val guard  = Guard.of("https://auth.example.com", api, Endpoint("https://auth.example.com/jwks"))(using stub)
      val blind  = Guard.of("https://auth.example.com", api, Endpoint("https://auth.example.com/gone"))(using stub)
      val scope  = "scope" -> Json.str("invoices:read")
      val token  = issuer.accessToken(api, app, "user-1", Instant.now(), scope).value
      val forged = TestIssuer(Issuer("https://auth.example.com")).accessToken(api, app, "user-1", Instant.now(), scope).value
      val id     = issuer.idToken(ClientId(api), "user-1", Instant.now(), scope, "client_id" -> Json.str("client-1"), "jti" -> Json.str("1")).value

      val program =
        for
          allowed <- guard.allow(Some(s"Bearer $token"), "invoices:read")
          narrow  <- guard.allow(Some(s"Bearer $token"), "invoices:write")
          others  <- List(Some(s"Bearer $forged"), Some(s"Bearer $id"), None).traverse(guard.allow(_, "invoices:read"))
          keyless <- blind.allow(Some(s"Bearer $token"), "invoices:read")
        yield (allowed.map(_.claims.subject), narrow, others.map(_.left.map(_.status)), keyless.left.map(_.status))

      program.unsafeRunSync() shouldBe (
        Right(Some("user-1")),
        Left(Refusal.InsufficientScope("invoices:write")),
        List(Left(401), Left(401), Left(401)),
        Left(503),
      )
    }
  }

  "the sessions recipe" should {
    "serve the stored token while it is valid, and renew it once for everyone who asks when it is not" in {
      val program =
        for
          store    <- Ref.of[IO, Map[String, String]](Map.empty)
          saves    <- Ref.of[IO, Int](0)
          sessions <- Sessions.of(oauth, user => store.get.map(_.get(user)), (user, text) => saves.update(_ + 1) >> store.update(_ + (user -> text)))
          flow     <- oauth.authorize(redirect, AuthorizationOptions.scoped("read"))
          tokens   <- oauth.complete(flow, AuthorizationCallback.fromUrl(server.approve(flow.url)))
          _        <- sessions.signedIn("ann", tokens)
          same     <- sessions.accessToken("ann")
          _        <- sessions.signedIn("ann", tokens.withIssuedAt(tokens.issuedAt.minusSeconds(7200)))
          renewed  <- List.fill(8)("ann").parTraverse(sessions.accessToken)
          again    <- sessions.accessToken("ann")
          nobody   <- sessions.accessToken("bob")
          saved    <- saves.get
        yield (same.contains(tokens.accessToken), renewed.distinct.size, renewed.head.exists(_ != tokens.accessToken), again == renewed.head, nobody, saved)

      program.unsafeRunSync() shouldBe (true, 1, true, true, None, 3)
    }
  }

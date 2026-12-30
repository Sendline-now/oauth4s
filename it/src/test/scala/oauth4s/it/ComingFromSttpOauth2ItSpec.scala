package oauth4s.it

import java.time.Instant
import java.net.ConnectException
import java.nio.file.{Files, Path, Paths}
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicReference
import java.net.{InetAddress, InetSocketAddress, ServerSocket}

import scala.concurrent.duration.*

import sttp.model.Uri
import cats.syntax.all.*
import org.scalatest.Assertion
import cats.effect.{IO, Ref, Resource}
import com.sun.net.httpserver.HttpServer
import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers
import sttp.client4.httpclient.cats.HttpClientCatsBackend
import sttp.client4.{basicRequest, Backend, SttpClientException}
import org.polyvariant.sttp.oauth2.json.JsonDecoder
import org.polyvariant.sttp.oauth2.json.circe.instances.*
import org.polyvariant.sttp.oauth2.common.{Error as OldError, OAuth2Exception, Scope as OldScope}
import org.polyvariant.sttp.oauth2.{AuthorizationCode as OldCode, Introspection as OldIntrospection, OAuth2TokenResponse, ScopeSelection, Secret as OldSecret}

import oauth4s.*
import oauth4s.json.Json
import oauth4s.internal.Urls
import oauth4s.http.HttpClient
import oauth4s.oidc.OidcClient
import oauth4s.it.docs.sttpoauth2.*
import oauth4s.http.sttp.SttpHttpClient
import oauth4s.testkit.FakeAuthorizationServer

import cats.effect.unsafe.implicits.global
import oauth4s.runtime.cats.CatsInstances.given

object ComingFromSttpOauth2ItSpec:
  private val guide    = Paths.get(sys.props("oauth4s.root"), "docs", "coming-from-sttp-oauth2.md")
  private val programs = Paths.get(sys.props("oauth4s.examples"), "SttpOauth2SideBySide.scala")

  private def lines(text: String): List[String] = text.linesIterator.map(_.trim).filter(_.nonEmpty).toList

  private def read(path: Path): String = Files.readString(path)

  private def program(name: String): List[String] =
    lines(read(programs)).dropWhile(_ != s"object $name:").takeWhile(_ != s"end $name")

  def examples(library: String): List[String] =
    raw"(?s)```scala $library\r?\n(.*?)```".r.findAllMatchIn(read(guide)).map(_.group(1)).toList

  def missing(library: String, name: String): List[String] =
    examples(library).flatMap(_.split(raw"\r?\n\r?\n")).filterNot(part => program(name).containsSlice(lines(part)))

  final case class Asked(path: String, method: String, authorization: Option[String], form: Map[String, String])

  final case class Answer(status: Int, body: String, headers: Map[String, String] = Map.empty)

  final class Scripted(server: HttpServer, script: AtomicReference[Asked => Answer], heard: AtomicReference[Vector[Asked]]):
    val address: String                      = s"http://127.0.0.1:${server.getAddress.getPort}"
    def asked: Vector[Asked]                 = heard.get
    def answer(reply: Asked => Answer): Unit = script.set(reply)
    def close(): Unit                        = server.stop(0)

  object Scripted:
    def start(first: Asked => Answer): Scripted =
      val server = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)
      val script = AtomicReference(first)
      val heard  = AtomicReference(Vector.empty[Asked])

      server.createContext(
        "/",
        exchange =>
          val body  = String(exchange.getRequestBody.readAllBytes(), StandardCharsets.UTF_8)
          val asked = Asked(
            exchange.getRequestURI.getPath,
            exchange.getRequestMethod,
            Option(exchange.getRequestHeaders.getFirst("Authorization")),
            Urls.form(body).parameters.toMap,
          )
          val reply = script.get()(asked)
          val bytes = reply.body.getBytes(StandardCharsets.UTF_8)

          heard.updateAndGet(_ :+ asked)
          exchange.getResponseHeaders.add("Content-Type", "application/json")
          reply.headers.foreach((name, value) => exchange.getResponseHeaders.add(name, value))
          exchange.sendResponseHeaders(reply.status, if bytes.isEmpty then -1 else bytes.length.toLong)
          if bytes.nonEmpty then exchange.getResponseBody.write(bytes)
          exchange.close(),
      ): Unit
      server.start()
      Scripted(server, script, heard)
    end start
  end Scripted

  final class Browser(kept: Ref[IO, Map[String, String]]) extends Session:
    def put(fields: Map[String, String]): IO[Unit] = kept.set(fields)
    def take: IO[Map[String, String]]              = kept.getAndSet(Map.empty)
    def seen: IO[Map[String, String]]              = kept.get

  def token(fields: (String, Json)*): Answer = Answer(200, Json.obj(fields*).render)

  val Full: List[(String, Json)] =
    List("access_token" -> Json.str("a-1"), "token_type" -> Json.str("Bearer"), "expires_in" -> Json.num(3600), "scope" -> Json.str("read"))

  def without(name: String): List[(String, Json)] = Full.filterNot(_._1 == name)

final class ComingFromSttpOauth2ItSpec extends AnyWordSpec, Matchers:
  import ComingFromSttpOauth2ItSpec.*

  private val redirect = "http://127.0.0.1/callback"

  private def scripted(first: Asked => Answer)(check: (Scripted, Backend[IO]) => IO[Assertion]): Assertion =
    val server = Resource.make(IO(Scripted.start(first)))(running => IO(running.close()))

    (server, HttpClientCatsBackend.resource[IO]()).tupled.use(check.tupled).unsafeRunSync()

  private def fake(check: (FakeAuthorizationServer, Backend[IO]) => IO[Assertion]): Assertion =
    val server = Resource.make(IO(FakeAuthorizationServer.start()))(running => IO(running.close()))

    (server, HttpClientCatsBackend.resource[IO]()).tupled.use(check.tupled).unsafeRunSync()

  private def browser: IO[Browser] = Ref.of[IO, Map[String, String]](Map.empty).map(Browser(_))

  private def uri(text: String): Uri = Uri.unsafeParse(text)

  private def oldService(server: Scripted, backend: Backend[IO]): Before.Service = Before.Service(uri(server.address), "orders", "s3cret", backend)

  private def newClient(server: Scripted, backend: Backend[IO]): OAuthClient[IO] = After.client(server.address, "orders", "s3cret", backend)

  private def oldSignIn(server: FakeAuthorizationServer, backend: Backend[IO]): Before.SignIn =
    Before.SignIn(uri(server.issuer.value), uri(redirect), server.clientId.value, server.clientSecret.value, backend)

  private def fakeClient(server: FakeAuthorizationServer, backend: Backend[IO]): OAuthClient[IO] =
    After.client(server.issuer.value, server.clientId.value, server.clientSecret.value, backend)

  private def failure[A](program: IO[A]): IO[Throwable] = program.attempt.map(_.fold(identity, value => fail(s"it answered $value")))

  private def refusal[A](program: IO[A]): IO[OAuthError] = failure(program).map {
    case refused: OAuthException => refused.error
    case other                   => fail(other)
  }

  "the guide" should {
    "show the code this spec runs, on both sides" in {
      (examples("sttp-oauth2").size, examples("oauth4s").size) shouldBe (4, 4)
      (missing("sttp-oauth2", "Before"), missing("oauth4s", "After")) shouldBe (Nil, Nil)
    }
  }

  "a token for a service" should {
    "be asked for with the same form by both, and kept by both" in scripted(_ => token(Full*)) { (server, backend) =>
      for
        cached <- oldService(server, backend).cached
        service = After.Service(newClient(server, backend))
        before <- List.fill(20)(oldService(server, backend).bearer(cached)).parSequence
        after  <- List.fill(20)(service.bearer).parSequence
      yield
        val form = Map("grant_type" -> "client_credentials", "client_id" -> "orders", "client_secret" -> "s3cret", "scope" -> "read")

        (before.toSet, after.toSet) shouldBe (Set("a-1"), Set("a-1"))
        server.asked shouldBe Vector.fill(2)(Asked("/token", "POST", None, form))
    }

    "come to both clients of one application, over one backend" in scripted(_ => token(Full*)) { (server, backend) =>
      val (before, after) = both(s"${server.address}/token", "orders", "s3cret", backend)

      for
        old   <- before.requestToken(None)
        fresh <- after.accessToken
      yield (old.accessToken.value, fresh.value, server.asked.distinct.size) shouldBe ("a-1", "a-1", 1)
    }

    "be renewed before it expires by oauth4s, and at the last moment by sttp-oauth2" in scripted(_ => token((("expires_in" -> Json.num(5)) :: without("expires_in"))*)) {
      (server, backend) =>
        def asked[A](program: IO[A]): IO[Int] =
          for
            start <- IO(server.asked.size)
            _     <- program
            end   <- IO(server.asked.size)
          yield end - start

        for
          cached <- oldService(server, backend).cached
          service = After.Service(newClient(server, backend))
          _      <- oldService(server, backend).bearer(cached) >> service.bearer
          _      <- IO.sleep(4300.millis)
          before <- asked(oldService(server, backend).bearer(cached))
          after  <- asked(service.bearer)
          _      <- IO.sleep(1.second)
          late   <- asked(oldService(server, backend).bearer(cached))
        yield (before, after, late) shouldBe (0, 1, 1)
    }

    "still be served by oauth4s when the early renewal fails" in scripted(_ => token((("expires_in" -> Json.num(5)) :: without("expires_in"))*)) { (server, backend) =>
      val service = After.Service(newClient(server, backend))

      for
        _      <- service.bearer
        _      <- IO(server.answer(_ => Answer(503, "down")))
        _      <- IO.sleep(4300.millis)
        served <- service.bearer
        _      <- IO.sleep(1.second)
        failed <- refusal(service.bearer)
      yield (served, failed) shouldBe ("a-1", OAuthError.UnexpectedStatus(503, "down"))
    }

    "report the time that is left in the cached answer of sttp-oauth2, and the whole lifetime in oauth4s" in scripted(_ => token(Full*)) { (server, backend) =>
      for
        cached <- oldService(server, backend).cached
        service = After.Service(newClient(server, backend))
        _      <- cached.requestToken(None) >> service.tokens.token
        _      <- IO.sleep(1100.millis)
        before <- cached.requestToken(None)
        after  <- service.tokens.token
      yield (before.expiresIn < 3599.seconds, after.expiresIn) shouldBe (true, Some(3600.seconds))
    }

    "need expires_in and token_type for sttp-oauth2 only, and never expire in oauth4s without the first" in scripted(_ => token(without("expires_in")*)) {
      (server, backend) =>
        val client = newClient(server, backend)

        for
          before  <- failure(oldService(server, backend).provider.requestToken(None))
          after   <- client.clientCredentials()
          _       <- IO(server.answer(_ => token(without("token_type")*)))
          typeless = (failure(oldService(server, backend).provider.requestToken(None)), client.clientCredentials()).tupled
          types   <- typeless
        yield
          before.getMessage should include("expires_in")
          types._1.getMessage should include("token_type")
          (after.expiresAt, after.isExpired(Instant.MAX), types._2.tokenType) shouldBe (None, false, TokenType.Bearer)
    }

    "be refused by both when it is not a bearer token, by oauth4s when it is used" in scripted(_ =>
      token((("token_type" -> Json.str("mac")) :: without("token_type"))*)
    ) { (server, backend) =>
      val client = newClient(server, backend)

      for
        before <- failure(oldService(server, backend).provider.requestToken(None))
        tokens <- client.clientCredentials()
        after  <- refusal(After.Service(client).bearer)
      yield
        before.getMessage should include("mac")
        (tokens.accessToken.value, after) shouldBe ("a-1", OAuthError.UnsupportedTokenType(TokenType.Other("mac")))
    }

    "go with every request of the wrapped backend, and of the few lines that replace it" in scripted {
      case Asked("/token", _, _, _) => token(Full*)
      case _                        => Answer(200, """"hello"""")
    } { (server, backend) =>
      val api = uri(s"${server.address}/api")

      for
        cached <- oldService(server, backend).cached
        before <- Before.Api(cached, backend).get(api)
        after  <- After.Api(After.Service(newClient(server, backend)).tokens, backend).get(api)
      yield
        (before.body, after.body) shouldBe (""""hello"""", """"hello"""")
        server.asked.filter(_.path == "/api").map(_.authorization) shouldBe Vector.fill(2)(Some("Bearer a-1"))
    }
  }

  "a sign-in" should {
    "work from start to end with each library" in fake { (server, backend) =>
      val after = After.SignIn(fakeClient(server, backend), RedirectUri(redirect))

      for
        session <- browser
        old     <- oldSignIn(server, backend).start(session)
        first   <- oldSignIn(server, backend).finish(session, uri(server.approve(old)))
        fresh   <- after.start(session)
        second  <- after.finish(session, server.approve(fresh))
      yield (first.scope, second.scope) shouldBe ("read", Some(Scope.of("read")))
    }

    "add only the challenge to the address of the browser" in fake { (server, backend) =>
      def query(link: String): Map[String, String] = Urls.queryOf(link).parameters.toMap

      for
        session <- browser
        old     <- oldSignIn(server, backend).start(session).map(query)
        fresh   <- After.SignIn(fakeClient(server, backend), RedirectUri(redirect)).start(session).map(query)
      yield
        (fresh.keySet -- old.keySet, old.keySet -- fresh.keySet) shouldBe (Set("code_challenge", "code_challenge_method"), Set.empty)
        (fresh - "state" - "code_challenge" - "code_challenge_method") shouldBe (old - "state")
    }

    "send an empty state and an empty scope from sttp-oauth2 when it was given none" in fake { (server, backend) =>
      IO(Urls.queryOf(oldSignIn(server, backend).provider.loginLink().toString).parameters.toMap)
        .map(query => (query.get("state"), query.get("scope")) shouldBe (Some(""), Some("")))
    }

    "be finished by oauth4s when sttp-oauth2 started it" in fake { (server, backend) =>
      val release = FirstRelease(fakeClient(server, backend), RedirectUri(redirect))

      for
        session <- browser
        old     <- oldSignIn(server, backend).start(session)
        tokens  <- release.finish(session, server.approve(old))
        _       <- oldSignIn(server, backend).start(session)
        forged  <- refusal(release.finish(session, server.approve(old)))
      yield (tokens.refreshToken.isDefined, forged) shouldBe (true, OAuthError.StateMismatch)
    }

    "not be finished by the plain code of oauth4s when sttp-oauth2 started it" in fake { (server, backend) =>
      for
        session <- browser
        old     <- oldSignIn(server, backend).start(session)
        refused <- refusal(After.SignIn(fakeClient(server, backend), RedirectUri(redirect)).finish(session, server.approve(old)))
      yield refused shouldBe OAuthError.MissingField("url")
    }

    "fail at the server when oauth4s started it with PKCE and an old instance finishes it" in fake { (server, backend) =>
      for
        session <- browser
        fresh   <- After.SignIn(fakeClient(server, backend), RedirectUri(redirect)).start(session)
        refused <- failure(oldSignIn(server, backend).finish(session, uri(server.approve(fresh))))
      yield
        refused shouldBe a[RuntimeException]
        refused.getMessage should include("invalid_grant")
    }

    "be finished by an old instance when the first release left PKCE out" in fake { (server, backend) =>
      val release = FirstRelease(fakeClient(server, backend), RedirectUri(redirect))

      for
        session <- browser
        first   <- release.start(session)
        old     <- oldSignIn(server, backend).finish(session, uri(server.approve(first)))
        second  <- release.start(session)
        fresh   <- release.finish(session, server.approve(second))
        third   <- After.SignIn(fakeClient(server, backend), RedirectUri(redirect)).start(session)
        next    <- release.finish(session, server.approve(third))
      yield (old.accessToken.value.nonEmpty, fresh.accessToken.value.nonEmpty, next.accessToken.value.nonEmpty) shouldBe (true, true, true)
    }

    "never be finished without a state, nor by an OpenID Connect client when it has no nonce" in fake { (server, backend) =>
      given HttpClient[IO] = SttpHttpClient(backend)

      val client = fakeClient(server, backend)
      val link   = oldSignIn(server, backend).provider.loginLink().toString
      val flow   = AuthorizationFlow(url = "", State(""), RedirectUri(redirect))

      for
        landed    <- IO(AuthorizationCallback.fromUrl(server.approve(link)))
        stateless <- refusal(client.complete(flow, landed))
        exchanged <- client.exchangeCode(landed.code.get, RedirectUri(redirect))
        oidc      <- OidcClient.discover[IO](server.issuer, server.clientId, ClientAuthentication.SecretPost(server.clientSecret))
        nonceless <- refusal(oidc.complete(flow.withState(State("s-1")), AuthorizationCallback.fromParameters(List("state" -> "s-1", "code" -> "c-1"))))
      yield
        (stateless, exchanged.accessToken.value.nonEmpty) shouldBe (OAuthError.StateMismatch, true)
        nonceless shouldBe a[OAuthError.InvalidFlow]
    }

    "need the scope in the answer for sttp-oauth2 only" in scripted(_ => token(without("scope")*)) { (server, backend) =>
      val before = OldCode.authCodeToToken[IO, OAuth2TokenResponse](uri(s"${server.address}/token"), uri(redirect), "orders", OldSecret("s3cret"), "c-1")(backend)

      for
        old   <- failure(before)
        fresh <- newClient(server, backend).exchangeCode(AuthorizationCode("c-1"), RedirectUri(redirect))
      yield
        old shouldBe a[JsonDecoder.Error]
        fresh.scope shouldBe None
        server.asked.map(_.form).distinct.size shouldBe 1
    }
  }

  "a refresh" should {
    "take a token that sttp-oauth2 obtained, and give one back" in fake { (server, backend) =>
      for
        session <- browser
        link    <- oldSignIn(server, backend).start(session)
        first   <- oldSignIn(server, backend).finish(session, uri(server.approve(link)))
        second  <- After.SignIn(fakeClient(server, backend), RedirectUri(redirect)).renew(first.refreshToken.get)
        third   <- oldSignIn(server, backend).renew(second.refreshToken.get.value)
      yield Set(first.accessToken.value, second.accessToken.value, third.accessToken.value).size shouldBe 3
    }

    "ask for a narrower scope by the name of RFC 6749 in oauth4s, and by another in sttp-oauth2" in scripted(_ => token(Full*)) { (server, backend) =>
      val narrower = ScopeSelection.OverrideWith(OldScope.of("read").toSet)

      for
        _ <- OldCode.refreshAccessToken[IO, OAuth2TokenResponse](uri(s"${server.address}/token"), "orders", OldSecret("s3cret"), "r-1", narrower)(backend)
        _ <- newClient(server, backend).refresh(RefreshToken("r-1"), Scope.of("read"))
      yield
        val common = Map("grant_type" -> "refresh_token", "refresh_token" -> "r-1", "client_id" -> "orders", "client_secret" -> "s3cret")

        server.asked.map(_.form) shouldBe Vector(common + ("scopes" -> "read"), common + ("scope" -> "read"))
    }

    "lose the old refresh token in both when the server does not repeat it, and keep it in a source" in scripted(_ => token(Full*)) { (server, backend) =>
      val client = newClient(server, backend)
      val stored = TokenResponse(AccessToken("a-0"), Instant.EPOCH).withExpiresIn(Some(1.second)).withRefreshToken(Some(RefreshToken("r-1")))

      for
        old    <- OldCode.refreshAccessToken[IO, OAuth2TokenResponse](uri(s"${server.address}/token"), "orders", OldSecret("s3cret"), "r-1")(backend)
        fresh  <- client.refresh(RefreshToken("r-1"))
        source <- TokenSource.refreshing(client, stored).token
      yield (old.refreshToken, fresh.refreshToken, source.refreshToken) shouldBe (None, None, Some(RefreshToken("r-1")))
    }
  }

  "stored tokens" should {
    val now    = Instant.parse("2026-01-01T00:00:00Z")
    val stored = TokenRow("a-0", Some("r-1"), "read write", None)

    "be used until they expire, and renewed at once when the row does not say when that is" in scripted(_ => token(Full*)) { (server, backend) =>
      def used(row: TokenRow): IO[(String, List[TokenRow])] =
        for
          saved  <- Ref.of[IO, List[TokenRow]](Nil)
          source <- UserTokens(newClient(server, backend), Scope.of("read", "write"), renewed => saved.update(renewed :: _)).of(row)
          token  <- source.accessToken
          _      <- source.accessToken
          rows   <- saved.get
        yield (token.value, rows)

      for
        realNow <- IO.realTimeInstant
        valid   <- used(stored.copy(expiresAt = Some(realNow.plusSeconds(600))))
        asked   <- IO(server.asked.size)
        late    <- used(stored.copy(expiresAt = Some(realNow.minusSeconds(600))))
        unknown <- used(stored)
      yield
        (valid, asked) shouldBe (("a-0", Nil), 0)
        (late._1, unknown._1) shouldBe ("a-1", "a-1")
        unknown._2.map(row => (row.accessToken, row.refreshToken, row.scope, row.expiresAt.isDefined)) shouldBe List(("a-1", Some("r-1"), "read", true))
        server.asked.map(_.form("refresh_token")) shouldBe Vector("r-1", "r-1")
    }

    "keep what a row says" in {
      val known = stored.copy(expiresAt = Some(now.plusSeconds(90)))

      row(restored(known, now), Scope.empty) shouldBe known
      row(TokenResponse(AccessToken("a-2"), now), Scope.of("read")) shouldBe TokenRow("a-2", None, "read", None)
    }

    "be read from the document of the server with the time it was saved, and not without" in {
      val document = Json.obj(Full*)

      (fromDocument(document, now).map(_.expiresAt), TokenResponse.fromJson(document).map(_ => ())) shouldBe (
        Right(Some(now.plusSeconds(3600))),
        Left(OAuthError.MissingField("issued_at")),
      )
    }

    "never be renewed when they are restored without a lifetime" in scripted(_ => token(Full*)) { (server, backend) =>
      val endless = TokenResponse(AccessToken("a-0"), Instant.EPOCH).withRefreshToken(Some(RefreshToken("r-1")))

      TokenSource.refreshing(newClient(server, backend), endless).accessToken.map(token => (token.value, server.asked) shouldBe ("a-0", Vector.empty))
    }
  }

  "an error" should {
    val refused = Answer(400, """{"error":"invalid_grant","error_description":"token r-1 of ann@example.com was revoked"}""")

    def oldRefresh(server: Scripted, backend: Backend[IO]): IO[OAuth2TokenResponse] =
      OldCode.refreshAccessToken[IO, OAuth2TokenResponse](uri(s"${server.address}/token"), "orders", OldSecret("s3cret"), "r-1")(backend)

    "be the body of the answer in the user grants of sttp-oauth2, and a code in oauth4s" in scripted(_ => refused) { (server, backend) =>
      for
        old     <- failure(oldRefresh(server, backend))
        service <- failure(oldService(server, backend).provider.requestToken(None))
        fresh   <- failure(newClient(server, backend).refresh(RefreshToken("r-1")))
      yield
        (old.getClass, old.getMessage) shouldBe (classOf[RuntimeException], refused.body)
        service should matchPattern { case OAuth2Exception(OldError.OAuth2ErrorResponse(OldError.OAuth2ErrorResponse.InvalidGrant, Some(_))) => }
        service.getMessage should include("ann@example.com")
        fresh should matchPattern { case failed: OAuthException if failed.error.isInstanceOf[OAuthError.Rejected] => }
        fresh.getMessage shouldBe "the server answered invalid_grant"
    }

    "be read by oauth4s with any status, and by sttp-oauth2 with a 4xx" in scripted(_ => Answer(200, refused.body)) { (server, backend) =>
      for
        gently  <- failure(oldRefresh(server, backend))
        service <- failure(oldService(server, backend).provider.requestToken(None))
        fresh   <- refusal(newClient(server, backend).refresh(RefreshToken("r-1")))
        _       <- IO(server.answer(_ => refused.copy(status = 500)))
        broken  <- failure(oldService(server, backend).provider.requestToken(None))
        read    <- refusal(newClient(server, backend).clientCredentials())
      yield
        gently shouldBe a[JsonDecoder.Error]
        service should matchPattern { case OAuth2Exception(OldError.HttpClientError(_, _)) => }
        broken should matchPattern { case OAuth2Exception(OldError.HttpClientError(_, _)) => }
        List(fresh, read).map { case OAuthError.Rejected(code, _, _) => code; case other => fail(other.message) } shouldBe List.fill(2)(ErrorCode.InvalidGrant)
    }

    "no longer be an SttpClientException when nobody answers" in {
      val free = Resource.fromAutoCloseable(IO(ServerSocket(0))).use(socket => IO(socket.getLocalPort))

      (free.toResource, HttpClientCatsBackend.resource[IO]()).tupled.use { (port, backend) =>
        val address = s"http://127.0.0.1:$port"

        for
          old   <- failure(Before.Service(uri(address), "orders", "s3cret", backend).provider.requestToken(None))
          fresh <- failure(After.client(address, "orders", "s3cret", backend).clientCredentials())
        yield
          old shouldBe a[SttpClientException.ConnectException]
          fresh shouldBe a[OAuthException]
          fresh.getCause shouldBe a[ConnectException]
      }
        .unsafeRunSync()
    }
  }

  "the transport" should {
    "follow a redirect with the secret for sttp-oauth2, and refuse it for oauth4s" in scripted {
      case Asked("/token", _, _, _) => Answer(307, "", Map("Location" -> "/moved"))
      case _                        => token(Full*)
    } { (server, backend) =>
      for
        old   <- oldService(server, backend).provider.requestToken(None)
        moved <- IO(server.asked)
        fresh <- refusal(newClient(server, backend).clientCredentials())
        asked <- IO(server.asked.drop(moved.size))
      yield
        (old.accessToken.value, moved.map(_.path), moved.last.form.get("client_secret")) shouldBe ("a-1", Vector("/token", "/moved"), Some("s3cret"))
        (fresh, asked.map(_.path)) shouldBe (OAuthError.UnexpectedStatus(307, ""), Vector("/token"))
    }

    "wait a minute for sttp-oauth2, and half of it for oauth4s" in {
      (basicRequest.options.readTimeout, SttpHttpClient.DefaultTimeout) shouldBe (1.minute, 30.seconds)
    }

    "not take a plain http address of another host in oauth4s" in {
      Endpoint.parse("http://keycloak:8080/token").isLeft shouldBe true
      an[IllegalArgumentException] should be thrownBy Endpoint("http://keycloak:8080/token")
      Endpoint.parse("http://localhost:8080/token").isRight shouldBe true
    }
  }

  "an introspection" should {
    val seen =
      """{"active":true,"client_id":"orders","domain":"shop","authorities":["ADMIN"],"scope":"read write","sub":"u-1","aud":["api","billing"],"exp":1893456000}"""

    "read the same document in both, with a hint in the request of oauth4s" in scripted(_ => Answer(200, seen)) { (server, backend) =>
      val before = Before.Checks(uri(server.address), "orders", "s3cret", backend)
      val client = newClient(server, backend)

      for
        old     <- before.introspection.introspect(OldSecret("a-1"))
        fresh   <- client.introspect(AccessToken("a-1"))
        allowed <- (before.mayRead("a-1"), After.Checks(client).mayRead("a-1")).tupled
      yield
        allowed shouldBe (true, true)
        (old.aud, fresh.audience) shouldBe (Some(OldIntrospection.SeqAudience(Seq("api", "billing"))), Vector("api", "billing"))
        (old.domain, fresh.raw.string("domain"), old.exp, old.sub) shouldBe (Some("shop"), Some("shop"), fresh.expiresAt, fresh.subject)
        server.asked(1).form.toSet -- server.asked(0).form.toSet shouldBe Set("token_type_hint" -> "access_token")
    }
  }

  "the password grant" should {
    "be asked for by name" in scripted(_ => token(Full*)) { (server, backend) =>
      password(newClient(server, backend), "ann", "pa55").map { _ =>
        server.asked.map(_.form) shouldBe Vector(
          Map("grant_type" -> "password", "username" -> "ann", "password" -> "pa55", "scope" -> "read", "client_id" -> "orders", "client_secret" -> "s3cret")
        )
      }
    }
  }

  "a scope" should {
    "hold one value per argument in oauth4s, and a whole list in one string in sttp-oauth2" in {
      (OldScope.of("read write").map(_.value), Scope.of("read write").contains("read"), Scope.parse("read write").contains("read")) shouldBe (
        Some("read write"),
        false,
        true
      )
    }
  }

  "a stub of sttp" should {
    "answer both" in {
      val (before, after) = both("https://auth.example.com/token", "orders", "s3cret", stub)

      (before.requestToken(None).map(_.accessToken.value), after.accessToken.map(_.value)).tupled.unsafeRunSync() shouldBe ("a-1", "a-1")
    }
  }

  "a secret" should {
    "print a number that depends on its value in sttp-oauth2, and nothing in oauth4s" in {
      (OldSecret("a-1").toString, AccessToken("a-1").toString) shouldBe (s"Secret(${"a-1".hashCode % 8191})", "AccessToken(***)")
    }
  }

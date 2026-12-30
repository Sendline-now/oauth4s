package oauth4s.benchmarks

import java.net.URI
import java.util.concurrent.TimeUnit

import scala.util.Try
import scala.compiletime.uninitialized

import org.openjdk.jmh.annotations.*

import cats.effect.IO
import sttp.model.Uri
import sttp.shared.Identity
import rapid.Task as RapidTask
import zio.{Runtime, Task, Unsafe}
import sttp.client4.DefaultSyncBackend
import com.nimbusds.oauth2.sdk.id.ClientID
import org.http4s.ember.client.EmberClientBuilder
import eu.timepit.refined.types.string.NonEmptyString
import sttp.client4.httpclient.cats.HttpClientCatsBackend
import org.polyvariant.sttp.oauth2.common.Scope as SttpScope
import com.nimbusds.oauth2.sdk.token.RefreshToken as NimbusRefreshToken
import kyo.{AllowUnsafe, Duration as KyoDuration, KyoApp, Sync as KyoSync}
import com.nimbusds.oauth2.sdk.auth.{ClientSecretPost, Secret as NimbusSecret}
import org.polyvariant.sttp.oauth2.{AuthorizationCode, ClientCredentials, OAuth2TokenResponse, Secret as SttpSecret}
import com.nimbusds.oauth2.sdk.{ClientCredentialsGrant, RefreshTokenGrant, Scope as NimbusScope, TokenRequest, TokenResponse as NimbusTokenResponse}

import oauth4s.runtime.kyo.KIO
import oauth4s.http.HttpClient
import oauth4s.http.jdk.JdkHttpClient
import oauth4s.http.sttp.SttpHttpClient
import oauth4s.http.http4s.Http4sHttpClient
import oauth4s.{ClientAuthentication, ClientId, ClientSecret, Effect, Endpoint, Endpoints, OAuthClient, OAuthClientConfig, RefreshToken, Scope as OAuthScope}

import oauth4s.Effect.blocking
import scala.concurrent.duration.given
import cats.effect.unsafe.implicits.given
import oauth4s.runtime.zio.ZioInstances.given
import oauth4s.runtime.kyo.KyoInstances.given
import oauth4s.runtime.cats.CatsInstances.given
import oauth4s.runtime.rapid.RapidInstances.given
import org.polyvariant.sttp.oauth2.json.circe.instances.*

trait ClientOps:
  def clientCredentials(): String
  def refresh(): String
  def close(): Unit

object ClientOps:
  private given AllowUnsafe = AllowUnsafe.embrace.danger

  private type Run[F[*]] = [A] => F[A] => A

  private val runTry: Run[Try]         = [A] => (attempt: Try[A]) => attempt.get
  private val runCats: Run[IO]         = [A] => (io: IO[A]) => io.unsafeRunSync()
  private val runZio: Run[Task]        = [A] => (task: Task[A]) => Unsafe.unsafe(u ?=> Runtime.default.unsafe.run(task).getOrThrow())
  private val runRapid: Run[RapidTask] = [A] => (task: RapidTask[A]) => task.sync()
  private val runKyo: Run[KIO]         = [A] => (io: KIO[A]) => KyoSync.Unsafe.evalOrThrow(KyoApp.runAndBlock(KyoDuration.fromScala(30.seconds))(io))

  def named(stack: String, refreshToken: String): ClientOps =
    stack match
      case "nimbus"              => NimbusOps(refreshToken)
      case "sttp-oauth2"         => SttpOauth2Ops(refreshToken)
      case "oauth4s-try"         => oauth4s[Try](runTry, JdkHttpClient[Try](), refreshToken, () => ())
      case "oauth4s-cats"        => oauth4s[IO](runCats, JdkHttpClient[IO](), refreshToken, () => ())
      case "oauth4s-zio"         => oauth4s[Task](runZio, JdkHttpClient[Task](), refreshToken, () => ())
      case "oauth4s-rapid"       => oauth4s[RapidTask](runRapid, JdkHttpClient[RapidTask](), refreshToken, () => ())
      case "oauth4s-kyo"         => oauth4s[KIO](runKyo, JdkHttpClient[KIO](), refreshToken, () => ())
      case "oauth4s-cats-http4s" =>
        val (client, release) = EmberClientBuilder.default[IO].build.allocated.unsafeRunSync()
        oauth4s[IO](runCats, Http4sHttpClient(client), refreshToken, () => release.unsafeRunSync())
      case "oauth4s-cats-sttp"   =>
        val (backend, release) = HttpClientCatsBackend.resource[IO]().allocated.unsafeRunSync()
        oauth4s[IO](runCats, SttpHttpClient(backend), refreshToken, () => release.unsafeRunSync())
      case other                 => throw IllegalArgumentException(s"no stack named $other")

  private def oauth4s[F[*]](run: Run[F], http: HttpClient[F], refreshToken: String, release: () => Unit)(using Effect[F]): ClientOps =
    given HttpClient[F] = http

    val authentication = ClientAuthentication.SecretPost(ClientSecret(AuthorizationServer.Secret))
    val endpoints      = Endpoints.of(Endpoint(AuthorizationServer.TokenEndpoint))
    val client         = OAuthClient[F](OAuthClientConfig(ClientId(AuthorizationServer.ClientName), authentication, endpoints))
    val scope          = OAuthScope.of(AuthorizationServer.Requested)
    val token          = RefreshToken(refreshToken)

    new ClientOps:
      def clientCredentials(): String = run(client.clientCredentials(scope)).accessToken.value
      def refresh(): String           = run(client.refresh(token)).accessToken.value
      def close(): Unit               = release()
  end oauth4s

end ClientOps

final class NimbusOps(refreshToken: String) extends ClientOps:
  private val endpoint       = URI.create(AuthorizationServer.TokenEndpoint)
  private val authentication = ClientSecretPost(ClientID(AuthorizationServer.ClientName), NimbusSecret(AuthorizationServer.Secret))
  private val scope          = NimbusScope(AuthorizationServer.Requested)
  private val grant          = RefreshTokenGrant(NimbusRefreshToken(refreshToken))

  def clientCredentials(): String = token(TokenRequest.Builder(endpoint, authentication, ClientCredentialsGrant()).scope(scope).build())
  def refresh(): String           = token(TokenRequest.Builder(endpoint, authentication, grant).build())
  def close(): Unit               = ()

  private def token(request: TokenRequest): String =
    val response = NimbusTokenResponse.parse(request.toHTTPRequest.send())

    if response.indicatesSuccess
    then response.toSuccessResponse.getTokens.getAccessToken.getValue
    else throw IllegalStateException(response.toErrorResponse.getErrorObject.toString)

final class SttpOauth2Ops(refreshToken: String) extends ClientOps:
  private val backend  = DefaultSyncBackend()
  private val endpoint = Uri.unsafeParse(AuthorizationServer.TokenEndpoint)
  private val clientId = NonEmptyString.unsafeFrom(AuthorizationServer.ClientName)
  private val secret   = SttpSecret(AuthorizationServer.Secret)
  private val scope    = SttpScope.of(AuthorizationServer.Requested)

  def clientCredentials(): String =
    ClientCredentials.requestToken[Identity](endpoint, clientId, secret, scope)(backend) match
      case Right(token) => token.accessToken.value
      case Left(error)  => throw IllegalStateException(error.toString)

  def refresh(): String =
    AuthorizationCode.refreshAccessToken[Identity, OAuth2TokenResponse](endpoint, clientId.value, secret, refreshToken)(backend).accessToken.value

  def close(): Unit = backend.close()

@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 5, time = 2)
@Measurement(iterations = 5, time = 2)
@Fork(3)
class ClientBenchmark:
  @Param(
    Array(
      "nimbus",
      "sttp-oauth2",
      "oauth4s-try",
      "oauth4s-cats",
      "oauth4s-zio",
      "oauth4s-rapid",
      "oauth4s-kyo",
      "oauth4s-cats-http4s",
      "oauth4s-cats-sttp",
    )
  )
  var stack: String = uninitialized

  private var client: ClientOps = uninitialized

  @Setup(Level.Trial)
  def setUp(): Unit =
    client = ClientOps.named(stack, AuthorizationServer.refreshToken())
    require(isJwt(client.clientCredentials()), s"$stack does not get a token with client credentials")
    require(isJwt(client.refresh()), s"$stack does not refresh a token")

  @TearDown(Level.Trial)
  def tearDown(): Unit = client.close()

  private def isJwt(token: String): Boolean = token.count(_ == '.') == 2

  @Benchmark def clientCredentials(): String = client.clientCredentials()
  @Benchmark def refresh(): String           = client.refresh()

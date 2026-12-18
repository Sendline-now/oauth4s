package oauth4s.benchmarks

import java.time.Instant
import java.util.concurrent.TimeUnit

import scala.compiletime.uninitialized

import org.openjdk.jmh.annotations.*

import oauth4s.json.JsonCodec
import oauth4s.json.zio.ZioJsonInstances
import oauth4s.json.circe.CirceInstances
import oauth4s.{ServerMetadata, TokenResponse}
import oauth4s.json.jsoniter.JsoniterInstances
import oauth4s.jwt.{Jwks, JwtError, UnverifiedJwt}

@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(3)
class CodecBenchmark:
  @Param(Array("native", "circe", "zio-json", "jsoniter"))
  var codec: String = uninitialized

  private val token = Fixtures.token("RS256")
  private val now   = Instant.now()

  private var json: JsonCodec = uninitialized

  @Setup(Level.Trial)
  def setUp(): Unit =
    json = codec match
      case "native"   => JsonCodec.native
      case "circe"    => CirceInstances.circeCodec
      case "zio-json" => ZioJsonInstances.zioJsonCodec
      case "jsoniter" => JsoniterInstances.jsoniterCodec
      case other      => throw IllegalArgumentException(s"no codec named $other")

    require(readToken().toOption.flatMap(_.claims.subject).contains(Fixtures.Subject), s"$codec does not read the token")
    require(readTokenResponse().exists(_.refreshToken.nonEmpty), s"$codec does not read the token response")
    require(readKeySet().toOption.exists(_.keys.size == Fixtures.keys.size), s"$codec does not read the key set")
    require(readDiscovery().exists(_.jwksUri.nonEmpty), s"$codec does not read the discovery document")
  end setUp

  @Benchmark def readToken(): Either[JwtError, UnverifiedJwt] = UnverifiedJwt.parse(token)(using json)

  @Benchmark def readTokenResponse(): Option[TokenResponse] = json.parse(Fixtures.tokenResponse).toOption.flatMap(TokenResponse.fromJson(_, now).toOption)

  @Benchmark def readKeySet(): Either[JwtError, Jwks] = Jwks.parse(Fixtures.keySet)(using json)

  @Benchmark def readDiscovery(): Option[ServerMetadata] = json.parse(Fixtures.discovery).toOption.flatMap(ServerMetadata.fromJson(_).toOption)

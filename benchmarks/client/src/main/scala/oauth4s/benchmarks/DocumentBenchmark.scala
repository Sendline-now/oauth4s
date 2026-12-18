package oauth4s.benchmarks

import java.time.Instant
import java.util.concurrent.TimeUnit

import org.openjdk.jmh.annotations.*

import com.nimbusds.oauth2.sdk.util.JSONObjectUtils
import org.polyvariant.sttp.oauth2.json.JsonDecoder
import org.polyvariant.sttp.oauth2.OAuth2TokenResponse
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import com.nimbusds.oauth2.sdk.TokenResponse as NimbusTokenResponse

import oauth4s.json.JsonCodec
import oauth4s.{ServerMetadata, TokenResponse}

import org.polyvariant.sttp.oauth2.json.circe.instances.*

@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(3)
class DocumentBenchmark:
  private val now      = Instant.now()
  private val access   = JsonCodec.native.parse(Fixtures.tokenResponse).toOption.flatMap(_.string("access_token"))
  private val keysAt   = JsonCodec.native.parse(Fixtures.discovery).toOption.flatMap(_.string("jwks_uri"))
  private val nimbus   = tokenResponseNimbus()
  private val sttp     = tokenResponseSttpOauth2()
  private val provider = discoveryNimbus()

  require(tokenResponseOauth4s().map(_.accessToken.value) == access, "oauth4s does not read the token response")
  require(nimbus.indicatesSuccess && Option(nimbus.toSuccessResponse.getTokens.getAccessToken.getValue) == access, "Nimbus does not read the token response")
  require(sttp.toOption.map(_.accessToken.value) == access, "sttp-oauth2 does not read the token response")
  require(discoveryOauth4s().flatMap(_.jwksUri).map(_.value) == keysAt, "oauth4s does not read the discovery document")
  require(Option(provider.getJWKSetURI).map(_.toString) == keysAt, "Nimbus does not read the discovery document")

  @Benchmark def tokenResponseOauth4s(): Option[TokenResponse] =
    JsonCodec.native.parse(Fixtures.tokenResponse).toOption.flatMap(TokenResponse.fromJson(_, now).toOption)

  @Benchmark def tokenResponseNimbus(): NimbusTokenResponse = NimbusTokenResponse.parse(JSONObjectUtils.parse(Fixtures.tokenResponse))

  @Benchmark def tokenResponseSttpOauth2(): Either[JsonDecoder.Error, OAuth2TokenResponse] = JsonDecoder[OAuth2TokenResponse].decodeString(Fixtures.tokenResponse)

  @Benchmark def discoveryOauth4s(): Option[ServerMetadata] = JsonCodec.native.parse(Fixtures.discovery).toOption.flatMap(ServerMetadata.fromJson(_).toOption)

  @Benchmark def discoveryNimbus(): OIDCProviderMetadata = OIDCProviderMetadata.parse(Fixtures.discovery)

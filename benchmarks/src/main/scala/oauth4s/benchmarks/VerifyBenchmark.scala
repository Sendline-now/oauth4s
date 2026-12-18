package oauth4s.benchmarks

import java.util.concurrent.TimeUnit

import scala.compiletime.uninitialized

import org.openjdk.jmh.annotations.*

@State(Scope.Benchmark)
@BenchmarkMode(Array(Mode.AverageTime))
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(3)
class VerifyBenchmark:
  @Param(Array("oauth4s", "nimbus", "jose4j", "auth0", "jwt-scala"))
  var library: String = uninitialized

  @Param(Array("RS256", "ES256"))
  var algorithm: String = uninitialized

  private var verifier: Verifier = uninitialized
  private var token: String      = uninitialized

  @Setup(Level.Trial)
  def setUp(): Unit =
    verifier = Verifier.checked(library, algorithm)
    token = Fixtures.token(algorithm)

  @Benchmark def verify(): Option[String] = verifier.subject(token)

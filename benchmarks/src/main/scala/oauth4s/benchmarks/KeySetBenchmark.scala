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
class KeySetBenchmark:
  @Param(Array("oauth4s", "nimbus", "jose4j", "jwt-scala"))
  var library: String = uninitialized

  private var token: String = uninitialized

  @Setup(Level.Trial)
  def setUp(): Unit =
    Verifier.checked(library, "RS256"): Unit
    token = Fixtures.token("RS256")
    require(verifyWithNewKeySet().contains(Fixtures.Subject), s"$library does not verify with a new key set")

  @Benchmark def verifyWithNewKeySet(): Option[String] = Verifier.named(library, Fixtures.keySet, "RS256").subject(token)

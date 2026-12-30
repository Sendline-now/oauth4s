import sbt.*

object Dependencies {

  object Versions {
    val scala3     = "3.9.0"
    val scala3Next = "3.10.1"

    val catsEffect        = "3.7.2"
    val catsEffectTesting = "1.8.0"

    val bridge4s = "1.0.1"

    val zio = "2.1.28"

    val kyo = "1.0.0-RC7"

    val rapid = "2.10.0"

    val ox = "1.1.3"

    val http4s = "0.23.39"

    val sttp = "4.2.0"

    val circe    = "0.14.17"
    val zioJson  = "1.1.3"
    val jsoniter = "2.45.0"

    val scalatest = "3.2.20"

    val nimbusJose  = "10.11.1"
    val nimbusOauth = "11.39.1"
    val jose4j      = "0.9.7"
    val javaJwt     = "4.6.2"
    val jwtScala    = "12.2.1"
    val sttpOauth2  = "0.21.0"
  }

  object Bridge4s {
    val core  = "now.sendline" %% "bridge4s-core"  % Versions.bridge4s
    val cats  = "now.sendline" %% "bridge4s-cats"  % Versions.bridge4s
    val zio   = "now.sendline" %% "bridge4s-zio"   % Versions.bridge4s
    val kyo   = "now.sendline" %% "bridge4s-kyo"   % Versions.bridge4s
    val rapid = "now.sendline" %% "bridge4s-rapid" % Versions.bridge4s
    val ox    = "now.sendline" %% "bridge4s-ox"    % Versions.bridge4s
  }

  object Cats {
    val catsEffect        = "org.typelevel" %% "cats-effect"                   % Versions.catsEffect
    val catsEffectTesting = "org.typelevel" %% "cats-effect-testing-scalatest" % Versions.catsEffectTesting % Test

    val all: Seq[ModuleID] = Seq(Bridge4s.cats, catsEffect, catsEffectTesting)
  }

  object Zio {
    val zio = "dev.zio" %% "zio" % Versions.zio

    val all: Seq[ModuleID] = Seq(Bridge4s.zio, zio)
  }

  object Kyo {
    val kyoCore = ("io.getkyo" %% "kyo-core" % Versions.kyo).excludeAll(ExclusionRule("org.openjdk.jmh"))

    val all: Seq[ModuleID] = Seq(Bridge4s.kyo, kyoCore)
  }

  object Rapid {
    val rapidCore = "com.outr" %% "rapid-core" % Versions.rapid

    val all: Seq[ModuleID] = Seq(Bridge4s.rapid, rapidCore)
  }

  object Ox {
    val oxCore = "com.softwaremill.ox" %% "core" % Versions.ox

    val all: Seq[ModuleID] = Seq(Bridge4s.ox, oxCore)
  }

  object Http4s {
    val client      = "org.http4s" %% "http4s-client"       % Versions.http4s
    val emberClient = "org.http4s" %% "http4s-ember-client" % Versions.http4s % Test

    val all: Seq[ModuleID] = Seq(client, emberClient)
  }

  object Sttp {
    val core = "com.softwaremill.sttp.client4" %% "core" % Versions.sttp

    val all: Seq[ModuleID] = Seq(core)
  }

  object Json {
    val circe: Seq[ModuleID] = Seq(
      "io.circe" %% "circe-core",
      "io.circe" %% "circe-parser",
    ).map(_ % Versions.circe)

    val zioJson = "dev.zio" %% "zio-json" % Versions.zioJson

    val jsoniter: Seq[ModuleID] = Seq(
      "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-core"   % Versions.jsoniter,
      "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-macros" % Versions.jsoniter % Test,
    )
  }

  object Benchmarks {
    val nimbusJose  = "com.nimbusds"          % "nimbus-jose-jwt"   % Versions.nimbusJose
    val nimbusOauth = "com.nimbusds"          % "oauth2-oidc-sdk"   % Versions.nimbusOauth
    val jose4j      = "org.bitbucket.b_c"     % "jose4j"            % Versions.jose4j
    val javaJwt     = "com.auth0"             % "java-jwt"          % Versions.javaJwt
    val jwtScala    = "com.github.jwt-scala" %% "jwt-circe"         % Versions.jwtScala
    val sttpOauth2  = "org.polyvariant"      %% "sttp-oauth2"       % Versions.sttpOauth2
    val sttpCirce   = "org.polyvariant"      %% "sttp-oauth2-circe" % Versions.sttpOauth2

    val sttpCats    = "com.softwaremill.sttp.client4" %% "cats"                % Versions.sttp
    val emberClient = "org.http4s"                    %% "http4s-ember-client" % Versions.http4s

    val tokens: Seq[ModuleID]  = Seq(nimbusJose, jose4j, javaJwt, jwtScala)
    val clients: Seq[ModuleID] = Seq(nimbusOauth, sttpOauth2, sttpCirce, sttpCats, emberClient)
  }

  object IntegrationTesting {
    val sttpCats        = "com.softwaremill.sttp.client4" %% "cats"                   % Versions.sttp       % Test
    val sttpOauth2      = "org.polyvariant"               %% "sttp-oauth2"            % Versions.sttpOauth2 % Test
    val sttpOauth2Circe = "org.polyvariant"               %% "sttp-oauth2-circe"      % Versions.sttpOauth2 % Test
    val sttpOauth2Cache = "org.polyvariant"               %% "sttp-oauth2-cache-cats" % Versions.sttpOauth2 % Test

    val all: Seq[ModuleID] = Seq(sttpCats, sttpOauth2, sttpOauth2Circe, sttpOauth2Cache)
  }

  object Testing {
    val scalatest = "org.scalatest" %% "scalatest" % Versions.scalatest % Test
    val scalactic = "org.scalactic" %% "scalactic" % Versions.scalatest % Test

    val all: Seq[ModuleID] = Seq(scalatest, scalactic)
  }

}

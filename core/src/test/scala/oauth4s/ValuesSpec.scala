package oauth4s

import org.scalatest.wordspec.AnyWordSpec
import org.scalatest.matchers.should.Matchers

final class ValuesSpec extends AnyWordSpec, Matchers:

  "a scope" should {
    "drop blanks and duplicates, keep the order, and render with the separator a provider wants" in {
      val scope = Scope.of("read", " write ", "", "read")

      (scope.values, scope.render, scope.render(","), Scope.empty.isEmpty, (scope ++ Scope.of("admin", "write")).values) shouldBe (
        Vector("read", "write"),
        "read write",
        "read,write",
        true,
        Vector("read", "write", "admin"),
      )
    }

    "be split at spaces only, since a comma may be part of a name, unless the provider is known to separate with commas" in {
      (Scope.parse(" read  write ").values, Scope.parse("a,b").values, Scope.parse("read,activity:read_all, b", ",").values, Scope.parse("").isEmpty) shouldBe (
        Vector("read", "write"),
        Vector("a,b"),
        Vector("read", "activity:read_all", "b"),
        true,
      )
    }
  }

  "PKCE" should {
    "derive the challenge of RFC 7636 appendix B from its verifier" in {
      val verifier = CodeVerifier.parse("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")

      (verifier.map(_.challenge(PkceMethod.S256).value), verifier.map(_.challenge(PkceMethod.Plain).value)) shouldBe (
        Right("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
        Right("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
      )
    }

    "refuse a verifier that is too short, too long or outside the unreserved characters" in {
      (CodeVerifier.parse("short"), CodeVerifier.parse("a" * 129), CodeVerifier.parse("a" * 42 + "+")) shouldBe (
        Left(OAuthError.InvalidCodeVerifier("it must be between 43 and 128 characters long")),
        Left(OAuthError.InvalidCodeVerifier("it must be between 43 and 128 characters long")),
        Left(OAuthError.InvalidCodeVerifier("it may only contain unreserved URI characters")),
      )
    }
  }

  "an endpoint" should {
    "be https, or http on a loopback address only, absolute and without a fragment" in {
      (
        Endpoint.parse("https://auth.example.com/token").map(_.value),
        Endpoint.parse("http://127.0.0.1:8080/token").map(_.value),
        Endpoint.parse("http://localhost/token").isRight,
        Endpoint.parse("http://auth.example.com/token"),
        Endpoint.parse("/token"),
        Endpoint.parse("https://auth.example.com/token#frag"),
        Endpoint.parse("https://auth example.com"),
        Endpoint.parse("https://user:secret@auth.example.com/token").left.map(_.message),
      ) shouldBe (
        Right("https://auth.example.com/token"),
        Right("http://127.0.0.1:8080/token"),
        true,
        Left(OAuthError.InvalidUrl("http://auth.example.com/token", "it must use https, or http on a loopback address")),
        Left(OAuthError.InvalidUrl("/token", "it must be an absolute URL")),
        Left(OAuthError.InvalidUrl("https://auth.example.com/token#frag", "it must not have a fragment")),
        Left(OAuthError.InvalidUrl("https://auth example.com", "it is not a valid URL")),
        Left("'https://auth.example.com/token' cannot be used: it must not carry credentials"),
      )
    }

    "throw on a literal that could never be used, where the mistake is the programmer's" in {
      (
        intercept[IllegalArgumentException](Endpoint("http://auth.example.com/token")).getMessage,
        intercept[IllegalArgumentException](ClientId("")).getMessage,
      ) shouldBe (
        "'http://auth.example.com/token' cannot be used: it must use https, or http on a loopback address",
        "requirement failed: a client id must not be empty",
      )
    }
  }

  "an issuer and a redirect URI" should {
    "be checked as the specifications ask: no query for an issuer, no fragment and a scheme for a redirect URI" in {
      (
        Issuer.parse("https://auth.example.com/tenant-1").map(_.value),
        Issuer.parse("https://auth.example.com?tenant=1").left.map(_.message),
        Issuer.parse("http://auth.example.com").isLeft,
        RedirectUri.parse("com.example.app:/callback").map(_.value),
        RedirectUri.parse("/callback").isLeft,
        RedirectUri.parse("https://app.example.com/cb#x").isLeft,
      ) shouldBe (
        Right("https://auth.example.com/tenant-1"),
        Left("'https://auth.example.com' cannot be used: an issuer must not have a query"),
        true,
        Right("com.example.app:/callback"),
        true,
        true,
      )
    }
  }

  "a client id or secret read from configuration" should {
    "be absent when the value is empty, instead of throwing" in {
      (ClientId.parse("app").map(_.value), ClientId.parse(""), ClientSecret.parse("s3cret").map(_.value), ClientSecret.parse("")) shouldBe (
        Some("app"),
        None,
        Some("s3cret"),
        None,
      )
    }
  }

  "a flow" should {
    val verifier = CodeVerifier.parse("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").toOption
    val flow     =
      AuthorizationFlow("https://auth.example.com/authorize?state=s1", State("s1"), RedirectUri("https://app.example.com/cb"))
        .withVerifier(verifier)
        .withNonce(Some(Nonce("n1")))
        .withAttribute("returnTo", "/settings")

    "come back the same from the strings it is stored as, with or without a verifier and a nonce" in {
      val bare = AuthorizationFlow(flow.url, flow.state, flow.redirectUri)

      (AuthorizationFlow.fromFields(flow.toFields), AuthorizationFlow.fromFields(bare.toFields), bare.toFields.keySet) shouldBe (
        Right(flow),
        Right(bare),
        Set("url", "state", "redirect_uri"),
      )
    }

    "refuse stored fields that lack the state or carry a verifier PKCE would not accept" in {
      (
        AuthorizationFlow.fromFields(flow.toFields - "state"),
        AuthorizationFlow.fromFields(flow.toFields.updated("state", "")),
        AuthorizationFlow.fromFields(flow.toFields.updated("code_verifier", "short")),
      ) shouldBe (
        Left(OAuthError.MissingField("state")),
        Left(OAuthError.MissingField("state")),
        Left(OAuthError.InvalidCodeVerifier("it must be between 43 and 128 characters long")),
      )
    }

    "give its attributes back by name" in {
      (flow.attribute("returnTo"), flow.attribute("other"), flow.toFields.get("attribute.returnTo")) shouldBe (Some("/settings"), None, Some("/settings"))
    }
  }

  "a callback" should {
    "be refused as a whole when a parameter that decides the flow is doubled, unreadable or contradicts another" in {
      val reasons = List("code=a&state=s1&state=s2", "code=a&code=b&state=s1", "code=a&state=%zz", "code=a&error=access_denied&state=s1", "code=a&iss=%C3%28%&state=s1")
        .map(query =>
          AuthorizationCallback.fromUrl(s"https://app.example.com/cb?$query").validated.left.map(_.message.stripPrefix("the callback is malformed: ")).swap.toOption
        )

      (reasons, AuthorizationCallback.fromUrl("https://app.example.com/cb?code=a&state=s1&utm=1&utm=2&x=%zz").validated.isRight) shouldBe (
        List(
          Some("'state' appears more than once"),
          Some("'code' appears more than once"),
          Some("'state' is not valid percent-encoding"),
          Some("it carries both a code and an error"),
          Some("'iss' is not valid percent-encoding"),
        ),
        true,
      )
    }

    "be read from a redirected URL, ignoring the fragment, or from a form_post body" in {
      val fromUrl  = AuthorizationCallback.fromUrl("https://app.example.com/cb?code=a%20b&state=s1&iss=https%3A%2F%2Fauth.example.com#_")
      val fromForm = AuthorizationCallback.fromForm("code=c1&state=s2&user=%7B%22email%22%3A%22a%40b.c%22%7D")

      (fromUrl.code.map(_.value), fromUrl.state.map(_.value), fromUrl.issuer, fromForm.code.map(_.value), fromForm.parameter("user")) shouldBe (
        Some("a b"),
        Some("s1"),
        Some("https://auth.example.com"),
        Some("c1"),
        Some("""{"email":"a@b.c"}"""),
      )
    }
  }

  "an error code" should {
    "be one of the registered ones, or kept as the server spelled it" in {
      (ErrorCode.parse("invalid_grant"), ErrorCode.parse("user_cancelled_authorize"), ErrorCode.parse("slow_down").value) shouldBe (
        ErrorCode.InvalidGrant,
        ErrorCode.Other("user_cancelled_authorize"),
        "slow_down",
      )
    }
  }

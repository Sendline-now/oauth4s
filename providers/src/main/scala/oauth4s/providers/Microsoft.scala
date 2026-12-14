package oauth4s.providers

import java.util.UUID

import scala.util.Try

import oauth4s.*
import oauth4s.json.{Json, JsonCodec}
import oauth4s.internal.{Requests, Urls}
import oauth4s.http.{HttpClient, HttpHeaders}
import oauth4s.oidc.{OidcClient, OidcConfig}
import oauth4s.jwt.{JwtClaims, JwtError}
import oauth4s.providers.internal.ProviderImpl

object Microsoft:
  val Name: String        = "microsoft"
  val DefaultScope: Scope = Scope.of("openid", "profile", "email")

  val UserInfo: Endpoint = Endpoint("https://graph.microsoft.com/oidc/userinfo")

  private val Host             = "https://login.microsoftonline.com"
  private val PersonalAccounts = UUID.fromString("9188040d-6c67-4c5b-b112-36a304b66dad")

  enum Tenant(val value: String):
    case Common        extends Tenant("common")
    case Consumers     extends Tenant("consumers")
    case Organizations extends Tenant("organizations")
    case Id(id: UUID)  extends Tenant(id.toString)

    def accepts(tenantId: UUID): Boolean =
      this match
        case Common        => true
        case Consumers     => tenantId == PersonalAccounts
        case Organizations => tenantId != PersonalAccounts
        case Id(id)        => tenantId == id

  object Tenant:
    def parse(id: String): Option[Tenant] = Try(UUID.fromString(id)).toOption.filter(_.toString.equalsIgnoreCase(id)).map(Id(_))

    def named[F[*]](domain: String)(using F: Effect[F], http: HttpClient[F], codec: JsonCodec): F[Tenant] =
      F.flatMap(Requests.getJson(s"$Host/${Urls.encode(domain)}/v2.0/.well-known/openid-configuration", Nil, HttpHeaders.empty)) { json =>
        val id = json.string("issuer").flatMap(issuer => parse(issuer.stripPrefix(s"$Host/").stripSuffix("/v2.0")))

        Requests.lift(id.toRight(OAuthError.MalformedResponse("the metadata of the domain names no tenant id")))
      }

  def issuer(tenant: Tenant): Issuer = Issuer(s"$Host/${tenant.value}/v2.0")

  def config(clientId: ClientId, clientSecret: ClientSecret, tenant: Tenant = Tenant.Common): OidcConfig =
    val base      = s"$Host/${tenant.value}"
    val endpoints =
      Endpoints
        .of(Endpoint(s"$base/oauth2/v2.0/authorize"), Endpoint(s"$base/oauth2/v2.0/token"))
        .withUserInfo(UserInfo)
        .withJwks(Endpoint(s"$base/discovery/v2.0/keys"))
        .withEndSession(Endpoint(s"$base/oauth2/v2.0/logout"))

    val client = OAuthClientConfig(clientId, ClientAuthentication.SecretPost(clientSecret), endpoints).withScope(DefaultScope)

    OidcConfig(client, issuer(tenant)).withClient(_.withoutIssuer).withValidation(_.withIssuerCheck(issuedBy(tenant)))
  end config

  def apply[F[*]](clientId: ClientId, clientSecret: ClientSecret, tenant: Tenant = Tenant.Common)(using Effect[F], HttpClient[F], JsonCodec): Provider[F] =
    from(config(clientId, clientSecret, tenant))

  def from[F[*]](config: OidcConfig)(using Effect[F], HttpClient[F], JsonCodec): Provider[F] =
    ProviderImpl.oidc(Name, OidcClient[F](config), pkce = true)((info, _) => profile(info.raw))

  def profile(json: Json): Either[OAuthError, UserProfile] =
    ProviderImpl.required(json, "sub").map { id =>
      new UserProfile(
        provider = Name,
        id = id,
        name = json.string("name"),
        username = None,
        email = json.string("email"),
        emailVerified = None,
        picture = json.string("picture"),
        raw = json,
      )
    }

  private def issuedBy(tenant: Tenant)(claims: JwtClaims): Either[JwtError, Unit] =
    for
      raw <- claims.string("tid").toRight(JwtError.MissingClaim("tid"))
      id  <- Try(UUID.fromString(raw)).toOption.toRight(JwtError.InvalidClaim("tid", "it is not a tenant id"))
      _   <- Either.cond(tenant.accepts(id), (), JwtError.InvalidClaim("tid", s"the token belongs to a tenant that '${tenant.value}' does not cover"))
      own  = issuer(Tenant.Id(id)).value
      _   <- Either.cond(claims.issuer.contains(own), (), JwtError.IssuerMismatch(Set(own), claims.issuer))
    yield ()

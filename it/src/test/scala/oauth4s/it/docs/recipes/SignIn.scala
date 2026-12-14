package oauth4s.it.docs.recipes.signin

import cats.effect.IO

import oauth4s.providers.{Login, Provider}
import oauth4s.{AuthorizationCallback, FlowSeal, RedirectUri}

import oauth4s.runtime.cats.CatsInstances.given

final class SignIn(provider: Provider[IO], redirect: RedirectUri, seal: FlowSeal):

  def begin(returnTo: String): IO[(String, String)] = // the address for the browser, and the value of its cookie
    for
      flow   <- provider.authorize(redirect)
      cookie <- seal.seal[IO](flow.withAttribute("returnTo", returnTo))
    yield (flow.url, cookie)

  def finish(cookie: Option[String], callback: AuthorizationCallback): IO[(Login, String)] =
    for
      sealedFlow <- IO.fromOption(cookie)(IllegalStateException("no sign-in was started in this browser"))
      flow       <- seal.open[IO](sealedFlow)
      login      <- provider.login(flow, callback)
    yield (login, flow.attribute("returnTo").getOrElse("/"))

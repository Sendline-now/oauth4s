package oauth4s.testkit

import java.net.{InetAddress, InetSocketAddress}
import java.util.concurrent.{Executors, TimeUnit}
import java.util.concurrent.atomic.AtomicInteger

import com.sun.net.httpserver.{HttpExchange, HttpServer}

import oauth4s.Endpoint

final class StrangeServer private (server: HttpServer):
  val stolen: AtomicInteger = AtomicInteger(0)

  def endpoint(path: String): Endpoint = Endpoint(s"http://127.0.0.1:${server.getAddress.getPort}$path")

  def close(): Unit = server.stop(0)

  private def start(): StrangeServer =
    List(301, 302, 303, 307, 308).foreach { status =>
      server.createContext(
        s"/redirect-$status",
        { exchange =>
          exchange.getResponseHeaders.add("Location", endpoint("/elsewhere").value)
          answer(exchange, status, "")
        }
      ): Unit
    }
    server.createContext(
      "/elsewhere",
      { exchange =>
        stolen.incrementAndGet()
        answer(exchange, 200, """{"access_token":"stolen"}""")
      }
    ): Unit
    server.createContext(
      "/endless",
      { exchange =>
        exchange.sendResponseHeaders(200, 0)
        try for _ <- 1 to 4096 do exchange.getResponseBody.write(new Array[Byte](4096))
        catch case _: java.io.IOException => ()
        finally exchange.close()
      }
    ): Unit
    server.createContext(
      "/stalled",
      { exchange =>
        exchange.sendResponseHeaders(200, 0)
        exchange.getResponseBody.write('{')
        exchange.getResponseBody.flush()
        TimeUnit.SECONDS.sleep(4)
        exchange.close()
      }
    ): Unit
    server.setExecutor(Executors.newCachedThreadPool { task =>
      val thread = Thread(task)
      thread.setDaemon(true)
      thread
    })
    server.start()
    this
  end start

  private def answer(exchange: HttpExchange, status: Int, body: String): Unit =
    exchange.getRequestBody.readAllBytes(): Unit
    exchange.sendResponseHeaders(status, if body.isEmpty then -1 else body.length.toLong)
    if body.nonEmpty then exchange.getResponseBody.write(body.getBytes)
    exchange.close()

object StrangeServer:
  def start(): StrangeServer = new StrangeServer(HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)).start()

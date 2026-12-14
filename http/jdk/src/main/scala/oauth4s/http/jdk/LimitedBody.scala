package oauth4s.http.jdk

import java.util.List as JavaList
import java.nio.ByteBuffer
import java.io.ByteArrayOutputStream
import java.util.concurrent.Flow.Subscription
import java.nio.charset.StandardCharsets
import java.net.http.HttpResponse.BodySubscriber
import java.util.concurrent.{CompletableFuture, CompletionStage}

import oauth4s.http.ResponseTooLargeException

import scala.jdk.CollectionConverters.given

private[jdk] final class LimitedBody(limit: Int) extends BodySubscriber[String]:
  private val result       = CompletableFuture[String]()
  private val buffer       = ByteArrayOutputStream()
  private var subscription = Option.empty[Subscription]

  def getBody: CompletionStage[String] = result

  def onSubscribe(started: Subscription): Unit =
    subscription = Some(started)
    started.request(Long.MaxValue)

  def onNext(chunks: JavaList[ByteBuffer]): Unit =
    chunks.asScala.foreach { chunk =>
      if buffer.size + chunk.remaining > limit
      then
        subscription.foreach(_.cancel())
        result.completeExceptionally(ResponseTooLargeException(limit)): Unit
      else if !result.isDone then
        val bytes = new Array[Byte](chunk.remaining)
        chunk.get(bytes)
        buffer.write(bytes, 0, bytes.length)
    }

  def onError(error: Throwable): Unit = result.completeExceptionally(error): Unit

  def onComplete(): Unit = result.complete(buffer.toString(StandardCharsets.UTF_8)): Unit

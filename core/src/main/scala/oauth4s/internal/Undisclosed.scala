package oauth4s.internal

import java.io.IOException

private[oauth4s] final class Undisclosed(original: Throwable)
    extends IOException(s"${original.getClass.getName}, whose message repeats the query of the request and is left out"):
  setStackTrace(original.getStackTrace)

private[oauth4s] object Undisclosed:
  private val MaxCauses = 10
  private val MinLength = 8

  def unless(url: String, cause: Throwable): Throwable =
    val query  = url.dropWhile(_ != '?').drop(1)
    val values = query +: Urls.form(query).parameters.map(_._2)
    val marks  = values.filter(_.length >= MinLength)

    if marks.nonEmpty && chain(cause).exists(message => marks.exists(message.contains))
    then Undisclosed(cause)
    else cause
  end unless

  private def chain(cause: Throwable): Iterator[String] =
    Iterator.iterate(cause)(_.getCause).takeWhile(_ != null).take(MaxCauses).flatMap(error => Option(error.getMessage))

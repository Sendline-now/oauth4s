package oauth4s.internal

private[oauth4s] object Printable:
  private val MaxLength = 200

  def of(text: String): String =
    val shown = text.take(MaxLength).map(char => if char.isControl || char == ' ' || char == ' ' then ' ' else char)

    if text.length <= MaxLength
    then shown
    else s"$shown..."

  def url(raw: String): String =
    val bare = raw.takeWhile(char => char != '?' && char != '#')

    bare.indexOf("://") match
      case -1     => of(bare)
      case scheme =>
        val (prefix, rest) = bare.splitAt(scheme + 3)
        val authority      = rest.takeWhile(_ != '/')

        of(s"$prefix${authority.substring(authority.lastIndexOf('@') + 1)}${rest.drop(authority.length)}")
  end url

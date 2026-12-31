package warden.flow

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.regex.Pattern

/** A regular expression of a rule, matched against text of the upload: the whole text must match.
  *
  * java.util.regex backtracks, and the author of the upload chooses the text. So a match may read at most
  * [[Pat.Steps]] characters (plus some per character of the text), however often it goes back; one that needs more
  * counts as "no match" and in [[Pat.overruns]], which makes the rule incomplete instead of silently quiet.
  */
final class Pat(val source: String) {
  private val compiled = Pattern.compile(source)
  private val known = new ConcurrentHashMap[String, java.lang.Boolean]

  def matches(from: String): Boolean = {
    val text = if (from == null) "" else from // of a function without a name, after a syntax error
    val seen = known.get(text)
    if (seen != null) seen
    else {
      val r =
        try compiled.matcher(new Counted(text, Pat.Steps + 20L * text.length)).matches
        catch { case Pat.TooManySteps | _: StackOverflowError => Pat.overruns.incrementAndGet(); return false }
      // Names repeat a lot; long texts don't, and would fill the heap.
      if (text.length <= 200 && known.size < 100_000) known.put(text, r)
      r
    }
  }

  private final class Counted(text: String, private var left: Long) extends CharSequence {
    def length: Int = text.length
    def charAt(i: Int): Char = { left -= 1; if (left < 0) throw Pat.TooManySteps; text.charAt(i) }
    def subSequence(from: Int, to: Int): CharSequence = text.subSequence(from, to)
    override def toString: String = text
  }
}

object Pat {
  val Steps = 1_000_000L
  val overruns = new AtomicInteger
  object TooManySteps extends RuntimeException(null, null, false, false)
}

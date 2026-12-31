package warden.flow

import io.shiftleft.codepropertygraph.generated.nodes.MethodParameterIn
import io.shiftleft.semanticcpg.language.*

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import scala.collection.mutable

/** The files of the upload as text, for the few things that the graph doesn't hold. Nothing of it is written out. */
class SourceText(root: Path, language: String) {
  private case class Lines(text: String, starts: Array[Int])
  private val cache = new java.util.LinkedHashMap[String, Lines](16, 0.75f, true) {
    override def removeEldestEntry(e: java.util.Map.Entry[String, Lines]): Boolean = size > 50
  }
  private def lines(file: String): Option[Lines] = Option(cache.get(file)).orElse {
    try {
      val t = new String(Files.readAllBytes(root.resolve(file)), UTF_8)
      val starts = mutable.ArrayBuilder.make[Int]
      starts += 0
      for (i <- 0 until t.length) if (t(i) == '\n' || t(i) == '\r' && !(i + 1 < t.length && t(i + 1) == '\n')) starts += i + 1
      val l = Lines(t, starts.result())
      cache.put(file, l)
      Some(l)
    } catch { case _: java.io.IOException | _: java.nio.file.InvalidPathException => None }
  }

  private def offset(l: Lines, line: Int, column: Int): Option[Int] =
    Option.when(line >= 1 && line <= l.starts.length && column >= 1)(l.starts(line - 1) + column - 1).filter(_ < l.text.length)

  /** Where the call that starts at (line, column) ends, exclusive: after the parenthesis that closes its arguments. */
  def endOfCall(file: String, line: Int, column: Int, name: String): Option[(Int, Int)] =
    for {
      l <- lines(file)
      from <- offset(l, line, column) if !l.text(from).isWhitespace
      end <- Lexer(l.text, language).endOfCall(from, name)
    } yield {
      val i = java.util.Arrays.binarySearch(l.starts, end)
      val n = if (i >= 0) i else -i - 2
      (n + 1, end - l.starts(n) + 1)
    }

  /** A parameter as it is written, with its annotation and default (Python; the graph has only its name). */
  def parameter(p: MethodParameterIn): String =
    (for {
      f <- p.file.name.nextOption()
      l <- lines(f)
      n <- p.lineNumber
      from <- offset(l, n, p.columnNumber.getOrElse(0) + Frontends.shift(language))
    } yield l.text.substring(from, Lexer(l.text, language).endOfItem(from))).getOrElse(p.code)
}

/** As much of the three languages' lexical structure as it takes to match brackets: strings and comments. */
class Lexer(text: String, language: String) {
  private val python = language == "python"
  private val Window = 100_000 // characters; a call longer than that gets no end

  /** The index after the string or comment that starts at i, or i. */
  private def skip(i: Int): Int = {
    val c = text(i)
    if (python && c == '#' || !python && text.startsWith("//", i)) lineEnd(i)
    else if (!python && text.startsWith("/*", i)) { val e = text.indexOf("*/", i + 2); if (e < 0) text.length else e + 2 }
    else if (c == '"' || c == '\'') {
      val triple = c.toString * 3
      if (text.startsWith(triple, i) && (python || c == '"')) {
        var j = i + 3
        while (j < text.length && !text.startsWith(triple, j)) j += (if (text(j) == '\\' && language != "kotlin") 2 else 1)
        math.min(j + 3, text.length)
      } else {
        var j = i + 1
        while (j < text.length && text(j) != c && text(j) != '\n') j += (if (text(j) == '\\') 2 else 1)
        math.min(j + 1, text.length)
      }
    } else i
  }
  private def lineEnd(i: Int) = { val e = text.indexOf('\n', i); if (e < 0) text.length else e }

  /** The index after the bracket that closes the one at i, or -1. */
  private def close(i: Int, stop: Int): Int = {
    var depth = 0
    var j = i
    while (j < stop) {
      val k = skip(j)
      if (k > j) j = k
      else {
        text(j) match {
          case '(' | '[' | '{' => depth += 1
          case ')' | ']' | '}' => depth -= 1; if (depth == 0) return j + 1
          case _ =>
        }
        j += 1
      }
    }
    -1
  }

  def endOfCall(from: Int, name: String): Option[Int] = {
    val any = name == "<init>" || name == "__init__"
    val stop = math.min(text.length, from + Window)
    var last = ""
    var i = from
    while (i < stop) {
      val k = skip(i)
      if (k > i) { if (text(i) != '/' && text(i) != '#') last = ""; i = k }
      else text(i) match {
        case c if Character.isJavaIdentifierStart(c) =>
          val s = i
          while (i < stop && Character.isJavaIdentifierPart(text(i))) i += 1
          last = text.substring(s, i)
        case '(' if last == name || any => return Option(close(i, stop)).filter(_ > 0)
        case '(' | '[' | '{' => i = close(i, stop); if (i < 0) return None; last = ""
        case ')' | ']' | '}' | ';' => return None
        case c => if (!c.isWhitespace && c != '<' && c != '>' && c != '`') last = ""; i += 1
      }
    }
    None
  }

  /** The index of the comma or closing bracket that ends the list item at `from`. */
  def endOfItem(from: Int): Int = {
    val stop = math.min(text.length, from + 5000)
    var i = from
    while (i < stop) {
      val k = skip(i)
      if (k > i) i = k
      else text(i) match {
        case '(' | '[' | '{' => i = close(i, stop); if (i < 0) return stop
        case ',' | ')' | ']' | '}' => return i
        case _ => i += 1
      }
    }
    stop
  }

  /** How deep brackets are nested. */
  def depth: Int = {
    var depth, most, i = 0
    while (i < text.length) {
      val k = skip(i)
      if (k > i) i = k
      else {
        text(i) match {
          case '(' | '[' | '{' => depth += 1; most = math.max(most, depth)
          case ')' | ']' | '}' => depth = math.max(0, depth - 1)
          case _ =>
        }
        i += 1
      }
    }
    most
  }
}

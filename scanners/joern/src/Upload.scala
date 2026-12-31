package warden.flow

import java.io.IOException
import java.nio.charset.{CodingErrorAction, MalformedInputException, StandardCharsets}
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.{FileVisitResult, FileVisitor, Files, InvalidPathException, LinkOption, Path}
import scala.collection.mutable

/** The files of one language in the upload.
  *
  * @param present how many there are
  * @param usable those that are given to Joern, relative to the root
  * @param lost others, and why
  * @param unnamed how many there are besides, with names that can't be told
  */
case class Listing(present: Int, usable: List[String], bytes: Long, lost: Map[String, String], unnamed: Int)

/** What the upload holds. The engine counts for itself, so that what Joern leaves out can't go unnoticed. */
object Upload {
  // A file of this size is generated or data. It costs Joern several hundred times its size in memory, so a few of
  // them would take the analysis of everything else with them.
  val MaxFileBytes = 1_000_000L

  // Parsers and type solvers recurse into nested code and walk back up from every node. Lexer.depth of real code
  // stays below a few hundred.
  val MaxDepth = 1000

  // Characters; the worker takes paths up to 2048 bytes.
  private val MaxName = 500

  /** Lists the regular files under root by language, without following symbolic links. The second value says whether
    * everything could be read: a directory that can't be listed may hide any file.
    */
  def list(root: Path, frontends: List[Frontend]): (Map[String, Listing], Boolean) = {
    val found = frontends.map(f => f.language -> mutable.ListBuffer[(String, Long, Option[String])]()).toMap
    var whole = true
    Files.walkFileTree(root, new FileVisitor[Path] {
      def preVisitDirectory(d: Path, a: BasicFileAttributes) = FileVisitResult.CONTINUE
      def visitFile(p: Path, a: BasicFileAttributes) = {
        if (a.isRegularFile) for (f <- frontends if endsWith(p, f.extension)) {
          val name = root.relativize(p)
          val text = name.toString
          // Joern gets names as text, so one that text can't hold can't be opened. And the worker refuses a report with
          // a path that it can't find, or with a backslash: such files are only counted.
          val problem = if (!same(name, text) || text.contains('\\') || text.length > MaxName) Some(Lost.Name) else if (a.size > MaxFileBytes) Some(Lost.Large) else None
          found(f.language) += ((text, a.size, problem))
        }
        FileVisitResult.CONTINUE
      }
      def visitFileFailed(p: Path, e: IOException) = { whole = false; FileVisitResult.CONTINUE }
      def postVisitDirectory(d: Path, e: IOException) = { if (e != null) whole = false; FileVisitResult.CONTINUE }
    })
    val listings = found.map { (language, files) =>
      val checked = files.toList.sortBy(f => (foreign(f._1), f._1)).map {
        case (name, size, None) => (name, size, unreadable(root.resolve(name), language))
        case x => x
      }
      language -> Listing(checked.size, checked.collect { case (n, _, None) => n }, checked.collect { case (_, s, None) => s }.sum,
        checked.collect { case (n, _, Some(why)) if why != Lost.Name => n -> why }.toMap, checked.count(_._3.contains(Lost.Name)))
    }
    (listings, whole)
  }

  // Files are in this order everywhere, so that what doesn't fit is other people's code first, then tests.
  private val vendored = Set("site-packages", "dist-packages", "node_modules", "vendor", "vendored", "_vendor", "_vendored", "third_party",
    "third-party", "thirdparty", "3rdparty", "external", "extern", "venv", ".venv", "env", ".tox", "virtualenv")
  private val tests = Set("test", "tests", "testing", "androidTest", "testFixtures")
  private def foreign(name: String): Int = {
    val dirs = name.split('/').dropRight(1)
    if (dirs.exists(vendored)) 2 else if (dirs.exists(tests)) 1 else 0
  }

  /** The first files, of half the size of all. */
  def half(root: Path, files: List[String]): List[String] = if (files.isEmpty) Nil else {
    val sizes = files.map(f => try Files.size(root.resolve(f)) catch { case _: IOException => 0L })
    val sums = sizes.scanLeft(0L)(_ + _).tail
    files.zip(sums).takeWhile(_._2 <= sums.last / 2).map(_._1)
  }

  private def endsWith(p: Path, extension: String) = p.getFileName.toString.endsWith(extension)

  private def unreadable(p: Path, language: String): Option[String] =
    try {
      val text = new String(Files.readAllBytes(p), StandardCharsets.UTF_8)
      Option.when(Lexer(text, language).depth > MaxDepth)(Lost.Parse)
    } catch { case _: IOException => Some(Lost.Tool) }

  /** Whether the text names the same file: bytes that aren't UTF-8 are lost in it. */
  private def same(p: Path, text: String) = try Path.of(text) == p catch { case _: InvalidPathException => false }
}

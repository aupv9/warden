package warden.flow

import java.nio.file.{Files, Path}
import scala.jdk.CollectionConverters.*
import scala.util.Using

/** RuleTest RULES TESTS LANGUAGE...: runs each language's rules on the small projects TESTS/<language>/<case>/.
  *
  * Fixture names end in .txt, so that no scanner and no build tool takes them for the repository's own code; the
  * runner strips it. A line that must be reported ends with the comment `flow: <rule>` (several: `flow: a, b`); a
  * finding anywhere else is an error, and so is a rule that no case expects. One JVM runs every case of a language.
  */
object RuleTest {
  private val expected = """(?://|#|/\*)\s*flow:\s*([a-z0-9-]+(?:\s*,\s*[a-z0-9-]+)*)\s*(?:\*/)?\s*$""".r.unanchored

  private def tree(dir: Path): List[Path] = Using.resource(Files.walk(dir))(_.iterator.asScala.toList.sorted)
  private def dirs(dir: Path): List[Path] =
    if (!Files.isDirectory(dir)) Nil
    else Using.resource(Files.list(dir))(_.iterator.asScala.filter(Files.isDirectory(_)).toList.sorted)

  /** The case as a project of its own, and the (file, line, rule) it wants. */
  private def unpack(from: Path, to: Path): Set[(String, Int, String)] =
    tree(from).filter(Files.isRegularFile(_)).flatMap { f =>
      val name = from.relativize(f).toString.stripSuffix(".txt")
      val out = to.resolve(name)
      Files.createDirectories(out.getParent)
      Files.copy(f, out)
      Files.readString(f).linesIterator.zipWithIndex.flatMap {
        case (expected(rules), i) => rules.split(",").iterator.map(r => (name, i + 1, r.trim))
        case _ => Nil
      }
    }.toSet

  private def rmTree(dir: Path): Unit = tree(dir).reverse.foreach(Files.deleteIfExists(_))

  def main(args: Array[String]): Unit = {
    val rules = Path.of(args(0))
    val tests = Path.of(args(1))
    var bad = 0
    for (language <- args.drop(2)) {
      val f = Frontends.all.find(_.language == language).getOrElse(sys.error(s"no such language: $language"))
      val spec = Spec.parse(Files.readString(rules.resolve(s"$language.json")), language)
      val only = sys.env.get("CASE").map(_.r)
      val cases = dirs(tests.resolve(language)).filter(c => only.forall(_.matches(c.getFileName.toString)))
      val t0 = System.nanoTime
      var covered = Set.empty[String]
      for (c <- cases) {
        val tmp = Files.createTempDirectory("flow-test")
        try {
          val want = unpack(c, tmp)
          covered ++= want.map(_._3)
          val files = tree(tmp).filter(_.toString.endsWith(f.extension)).map(tmp.relativize(_).toString)
          val Graph(cpg, lost) = f.graph(tmp, files, spec)
          try {
            val engine = new Engine(cpg, spec, new SourceText(tmp, language))
            val done = spec.rules.map(r => r -> engine.run(r, System.nanoTime + 60_000_000_000L))
            val got = done.flatMap(_._2.findings)
            val places = got.map(x => (x.steps.last.file, x.steps.last.line, x.rule.id)).toSet
            val missing = want -- places
            val extra = got.filterNot(x => want((x.steps.last.file, x.steps.last.line, x.rule.id)))
            val unfinished = done.collect { case (r, o) if !o.complete => r.id }
            if (missing.isEmpty && extra.isEmpty && lost.isEmpty && unfinished.isEmpty) println(s"ok   $language/${c.getFileName} (${want.size} expected)")
            else {
              bad += 1
              println(s"FAIL $language/${c.getFileName}")
              for ((file, line, r) <- missing.toList.sorted) println(s"  not found: $r at $file:$line")
              for ((file, why) <- lost.toList.sorted) println(s"  not analyzed as a whole: $file ($why)")
              for (r <- unfinished) println(s"  didn't finish: $r")
              for (x <- extra) println(s"  not expected: ${x.rule.id}: " + x.steps.map(s => s"${s.file}:${s.line}").mkString(" -> "))
            }
          } finally cpg.close()
        } catch {
          case e: Throwable => bad += 1; println(s"FAIL $language/${c.getFileName}: $e")
        } finally rmTree(tmp)
      }
      if (only.isEmpty) for (r <- spec.rules if !covered(r.id)) { bad += 1; println(s"FAIL $language: no case expects a finding of ${r.id}") }
      println(f"$language: ${cases.size} cases, ${spec.rules.size} rules, ${(System.nanoTime - t0) / 1e9}%.1f s")
    }
    if (bad > 0) { println(s"$bad failed"); sys.exit(1) }
  }
}

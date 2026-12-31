package warden.flow

import ujson.{Arr, Obj}

import java.io.PrintStream
import java.nio.file.StandardCopyOption.{ATOMIC_MOVE, REPLACE_EXISTING}
import java.nio.file.{Files, Path}
import scala.collection.mutable

/** The findings of one language so far, as the worker process leaves them for the main one.
  *
  * @param lost files that aren't in the graph, or not as a whole
  * @param graph whether the graph was built
  * @param complete the rules that ran to their end
  * @param cut the rules that ran, but not to their end
  */
case class Result(lost: Map[String, String], graph: Boolean, complete: List[String], cut: List[String], findings: List[Result.Flow])

object Result {
  /** end: line and column after the call, 0 = unknown. */
  case class Flow(rule: String, steps: List[Step], endLine: Int, endColumn: Int)

  val none: Result = Result(Map.empty, false, Nil, Nil, Nil)

  def write(r: Result, to: Path): Unit = {
    val v = Obj("graph" -> r.graph, "complete" -> r.complete, "cut" -> r.cut, "lost" -> r.lost,
      "findings" -> Arr.from(r.findings.map(f => Obj("rule" -> f.rule, "end" -> Arr(f.endLine, f.endColumn),
        "steps" -> Arr.from(f.steps.map(s => Arr(s.file, s.line, s.column)))))))
    // Another file first: the main process may stop this one at any moment, and reads what is there.
    val part = to.resolveSibling(s"${to.getFileName}.part")
    Files.writeString(part, ujson.write(v))
    Files.move(part, to, ATOMIC_MOVE, REPLACE_EXISTING)
  }

  def read(from: Path): Result =
    if (!Files.exists(from)) none
    else {
      val v = ujson.read(Files.readString(from))
      def strings(k: String) = v(k).arr.map(_.str).toList
      Result(v("lost").obj.map((k, x) => k -> x.str).toMap, v("graph").bool, strings("complete"), strings("cut"),
        v("findings").arr.map(f => Flow(f("rule").str,
          f("steps").arr.map(s => Step(s(0).str, s(1).num.toInt, s(2).num.toInt)).toList, f("end")(0).num.toInt, f("end")(1).num.toInt)).toList)
    }
}

/** The files that took too long: the main process starts again without them. */
object Slow {
  val Exit = 42 // the JVM uses 1, 3 and 134
  val Graph = 43 // no graph of all the files in good time; there may be one of fewer
  def path(result: Path): Path = result.resolveSibling(s"${result.getFileName}.slow")
  def read(result: Path): List[String] = ujson.read(Files.readString(path(result))).arr.map(_.str).toList

  /** Ends this process when a file takes longer than `limit`: one file can be written so that it takes hours. And when
    * there is no result, that is no graph, at the time `graph`.
    */
  def watch(limit: Long, graph: Long, result: Path): Unit = {
    val t = new Thread(() =>
      while (true) {
        Thread.sleep(500)
        if (System.nanoTime > graph && !Files.exists(result)) Runtime.getRuntime.halt(Graph)
        val slow = Watch.longerThan(limit)
        if (slow.nonEmpty) { Files.writeString(path(result), ujson.write(slow)); Runtime.getRuntime.halt(Exit) }
      }, "watch")
    t.setDaemon(true)
    t.start()
  }
}

/** Worker LANGUAGE RULES SRC FILES RESULT MILLISECONDS: one language in a process of its own, so that whatever
  * the upload makes it do (run out of memory or stack, never end) costs that language only. FILES is a JSON list.
  * After every rule RESULT is written anew.
  */
object Worker {
  private val MaxFindings = 1000 // of one rule

  def main(args: Array[String]): Unit = {
    val Array(language, rules, src, files, result, budget) = args
    val deadline = System.nanoTime + budget.toLong * 1_000_000
    val log = System.err
    // Joern and the Kotlin compiler print too, stack traces with pieces of the upload among them.
    val nowhere = new PrintStream(java.io.OutputStream.nullOutputStream)
    System.setOut(nowhere)
    System.setErr(nowhere)
    var failure: Throwable = null
    // A file may take a tenth of the language's time.
    Slow.watch(math.max(java.lang.Long.getLong("warden.slowest", 20_000L), budget.toLong / 10) * 1_000_000, System.nanoTime + budget.toLong * 600_000, Path.of(result))
    val run: Runnable = () =>
      try work(language, Path.of(rules), Path.of(src), Path.of(files), Path.of(result), deadline, s => log.println(s))
      catch { case e: Throwable => failure = e }
    // Parsers recurse into nested code: a deep stack costs nothing until it's used.
    val t = new Thread(null, run, "flow", 1L << 30)
    t.start()
    t.join()
    if (failure != null) {
      log.println(s"$language: ${Log.where(failure)}")
      Runtime.getRuntime.halt(1)
    }
    // Not exit: Joern leaves threads and hooks behind that may wait.
    Runtime.getRuntime.halt(0)
  }

  private def work(language: String, rules: Path, src: Path, files: Path, result: Path, deadline: Long, log: String => Unit): Unit = {
    val start = System.nanoTime
    def seconds = f"${(System.nanoTime - start) / 1e9}%.1f s"
    val frontend = Frontends.all.find(_.language == language).get
    val spec = Spec.parse(Files.readString(rules.resolve(s"$language.json")), language)
    val names = ujson.read(Files.readString(files)).arr.map(_.str).toList
    val graph = frontend.graph(src, names, spec, log)
    log(s"$language: graph of ${names.size} files (${graph.lost.size} not whole) after $seconds")
    val texts = new SourceText(src, language)
    val engine = new Engine(graph.cpg, spec, texts)
    var state = Result(graph.lost, true, Nil, Nil, Nil)
    Result.write(state, result)
    for ((rule, i) <- spec.rules.zipWithIndex) {
      val now = System.nanoTime
      // An equal share of what is left, and what the quick ones leave goes to the others.
      val until = now + math.max(0L, deadline - now) / (spec.rules.size - i) * (if (i == spec.rules.size - 1) 1 else 2)
      val o =
        try engine.run(rule, math.min(until, deadline))
        catch {
          case e: OutOfMemoryError => throw e
          case e: Throwable => log(s"$language: ${rule.id}: ${Log.where(e)}"); Outcome(Nil, false)
        }
      // More than anyone reads, and the main process has to hold them all.
      val many = o.findings.size > MaxFindings
      val flows = o.findings.take(MaxFindings).map { f =>
        val s = f.steps.last
        val end = if (f.call.isEmpty || s.column == 0) None else texts.endOfCall(s.file, s.line, s.column, f.call)
        Result.Flow(rule.id, Sarif.shorten(f.steps), end.map(_._1).getOrElse(0), end.map(_._2).getOrElse(0))
      }
      log(f"$language: ${rule.id}: ${flows.size} findings${if (o.complete && !many) "" else ", INCOMPLETE"}, ${(System.nanoTime - now) / 1e9}%.1f s")
      state = state.copy(findings = state.findings ++ flows, complete = if (o.complete && !many) state.complete :+ rule.id else state.complete,
        cut = if (o.complete && !many) state.cut else state.cut :+ rule.id)
      Result.write(state, result)
    }
    log(s"$language: done after $seconds")
  }
}

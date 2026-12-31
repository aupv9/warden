package warden.flow

import java.lang.management.ManagementFactory
import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*

/** warden-flow BUDGET SRC OUT: scans the tree SRC for at most BUDGET seconds and writes the SARIF OUT.
  *
  * Exit code 0: the report is written, and everything was analyzed, except files that are too large or not valid code.
  * 10: the report is written, but the engine failed at something: a language, a rule, a file. The report names it in
  * both cases. Anything else: no report, because of the call or the image; nothing in an upload may lead to that.
  *
  * The rules are those in the directory of the system property warden.rules.
  */
object Main {
  /** One language: what there is of it and what came out. `ran`: its process ended on its own, without an error. */
  case class Part(spec: Spec, listing: Listing, result: Result, ran: Boolean)

  // What the main process keeps for itself at the end: to stop a language, merge and write the report.
  private val Reserve = 10

  def main(args: Array[String]): Unit =
    try sys.exit(run(args))
    catch {
      case e: Spec.Invalid => System.err.println(s"warden-flow: ${e.getMessage}"); sys.exit(3)
      case e: Throwable => System.err.println(s"warden-flow: ${Log.where(e)}"); sys.exit(1)
    }

  private def run(args: Array[String]): Int = {
    if (args.length != 3 || !args(0).matches("[1-9]\\d{0,5}")) { System.err.println("usage: warden-flow BUDGET SRC OUT"); return 2 }
    // File names are bytes, and Java reads them by the locale: with any other one, names that aren't ASCII are lost.
    if (System.getProperty("sun.jnu.encoding") != "UTF-8") { System.err.println("warden-flow: needs a UTF-8 locale (LC_ALL=C.UTF-8)"); return 2 }
    val start = System.nanoTime
    val budget = args(0).toInt
    val end = start + TimeUnit.SECONDS.toNanos(math.max(budget - Reserve, budget / 2))
    val rules = Path.of(System.getProperty("warden.rules", "/opt/warden/rules"))
    val src = Path.of(args(1)).toAbsolutePath.normalize
    val specs = Frontends.all.map(f => f -> Spec.parse(Files.readString(rules.resolve(s"${f.language}.json")), f.language))
    val (listings, whole) = Upload.list(src, Frontends.all)
    for ((l, x) <- listings if x.unnamed > 0) System.err.println(s"$l: ${x.unnamed} files with names that can't be told")
    if (!whole) System.err.println("warden-flow: a directory or file can't be read")

    val tmp = Files.createTempDirectory("warden-flow")
    var left = specs.map((f, _) => listings(f.language)).filter(_.usable.nonEmpty)
    val parts = specs.map { (f, spec) =>
      val l = listings(f.language)
      if (l.usable.isEmpty) Part(spec, l, Result(Map.empty, true, spec.rules.map(_.id), Nil, Nil), true)
      else {
        // Time by size, but a small language gets something also beside a huge one.
        def weight(x: Listing) = x.bytes + 200_000.0
        val share = ((end - System.nanoTime) * weight(l) / left.map(weight).sum).toLong
        left = left.tail
        val (result, ran) = language(f, l, rules, src, tmp, math.max(share, 0L))
        Part(spec, l, result, ran)
      }
    }
    Files.writeString(Path.of(args(2)), Sarif.render(parts, whole))
    System.err.println(s"warden-flow: ${parts.map(_.result.findings.size).sum} findings after ${(System.nanoTime - start) / 1000000000} s")
    if (parts.forall(Sarif.complete(_, whole))) 0 else 10
  }

  /** Runs one language in a process of its own and returns what it left, however it ended. */
  private def language(f: Frontend, l: Listing, rules: Path, src: Path, tmp: Path, nanos: Long): (Result, Boolean) = {
    val start = System.nanoTime
    val end = start + nanos
    // Tried again without the files that took too long, and with half of the files when there is no graph of all of them
    // (memory, time, a crash that takes several files): the first half, which is the project's own code (Upload.list).
    // Whoever sends more than a few such files gets no result.
    def again(files: List[String], out: Map[String, String], tries: Int): (Result, Boolean) = {
      val dir = Files.createTempDirectory(tmp, f.language)
      val (result, code, slow) =
        try {
          val (r, c) = attempt(f, files, rules, src, dir, end - System.nanoTime)
          (r, c, if (c.contains(Slow.Exit)) Slow.read(dir.resolve("result")) else Nil)
        } catch { case e: Exception => System.err.println(s"${f.language}: ${Log.where(e)}"); (Result.none, None, Nil) }
      clear(dir)
      val half = Upload.half(src, files)
      val time = end - System.nanoTime
      if (tries > 1 && slow.nonEmpty) {
        System.err.println(s"${f.language}: ${slow.size} files take too long")
        again(files.filterNot(slow.toSet), out ++ slow.map(_ -> Lost.Time), tries - 1)
      } else if (tries > 1 && !code.contains(0) && !result.graph && half.nonEmpty && time > nanos / 5) {
        System.err.println(s"${f.language}: no graph, again with ${half.size} of ${files.size} files")
        again(half, out ++ files.drop(half.size).map(_ -> (if (code.contains(Slow.Graph)) Lost.Time else Lost.Tool)), tries - 1)
      } else (result.copy(lost = result.lost ++ out ++ slow.map(_ -> Lost.Time)), code.contains(0))
    }
    again(l.usable, Map.empty, 4)
  }

  /** The result and the exit code, none if it was stopped. */
  private def attempt(f: Frontend, names: List[String], rules: Path, src: Path, dir: Path, nanos: Long): (Result, Option[Int]) = {
    val files = dir.resolve("files")
    val result = dir.resolve("result")
    Files.writeString(files, ujson.write(ujson.Arr.from(names)))
    val millis = math.max(nanos, 0L) / 1_000_000
    // This JVM's own flags, except those for its size: the child does the work (flow.args keeps this one small).
    val size = List("-Xmx", "-Xms", "-Xss", "-XX:MaxRAMPercentage", "-XX:TieredStopAtLevel", "-XX:+UseSerialGC", "-Dwarden.worker=")
    val flags = ManagementFactory.getRuntimeMXBean.getInputArguments.asScala.toList.filterNot(a => size.exists(a.startsWith))
    val worker = System.getProperty("warden.worker", "-XX:MaxRAMPercentage=70 -Xss64m").split(' ').toList.filter(_.nonEmpty)
    // Exit at once when the heap is full: Joern catches everything, that too, and would go on without the file.
    val command = List(Path.of(System.getProperty("java.home"), "bin", "java").toString) ++ flags ++ worker ++
      List("-XX:+ExitOnOutOfMemoryError", s"-Djava.io.tmpdir=$dir", "-cp", System.getProperty("java.class.path"), "warden.flow.Worker",
        f.language, rules.toString, src.toString, files.toString, result.toString, millis.toString)
    val b = new ProcessBuilder(command.asJava).inheritIO()
    // Joern reads settings from the environment; what it needs is here. Working directory: an empty one.
    b.environment.keySet.asScala.toList.filterNot(Set("PATH", "HOME", "LANG", "LC_ALL", "LD_LIBRARY_PATH")).foreach(b.environment.remove)
    b.environment.put("JOERN_MAX_CODE_LENGTH", "4000")
    b.environment.put("JAVASRC_FETCH_DEPENDENCIES", "no-fetch")
    b.directory(Files.createDirectory(dir.resolve("empty")).toFile)
    val p = b.start()
    running = Some(p)
    // Rules end by themselves at the deadline; the graph doesn't, and a rule may be late by one step.
    val code = Option.when(p.waitFor(millis + 3000, TimeUnit.MILLISECONDS))(p.exitValue)
    if (code.isEmpty) p.destroyForcibly().waitFor()
    if (!code.contains(0) && !code.contains(Slow.Exit))
      System.err.println(s"${f.language}: ${code match {
          case None | Some(Slow.Graph) => "out of time"
          case Some(3) => "out of memory" // -XX:+ExitOnOutOfMemoryError
          case Some(c) => s"ended with $c"
        }}")
    (Result.read(result), code)
  }

  /** /tmp is small: what one language left there would be missing for the next. */
  private def clear(dir: Path): Unit =
    try scala.util.Using.resource(Files.walk(dir))(_.iterator.asScala.toList.reverse.foreach(Files.deleteIfExists(_)))
    catch { case _: java.io.IOException => }

  @volatile private var running: Option[Process] = None
  Runtime.getRuntime.addShutdownHook(new Thread(() => running.foreach(_.destroyForcibly())))
}

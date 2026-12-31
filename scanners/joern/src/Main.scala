package warden.flow

import java.lang.management.ManagementFactory
import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*

/** warden-flow BUDGET SRC OUT: scans the tree SRC for at most BUDGET seconds and writes the SARIF OUT.
  *
  * Exit code 0: the report is written, and everything was analyzed to the end or the report names the files that
  * weren't. 10: the report is written, but a language or a rule didn't finish. Anything else: no report.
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
      case e: Exception => System.err.println(s"warden-flow: ${e.getClass.getName}"); sys.exit(1)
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
    if (whole && parts.forall(p => p.ran && p.result.cut.isEmpty)) 0 else 10
  }

  /** Runs one language in a process of its own and returns what it left, however it ended. */
  private def language(f: Frontend, l: Listing, rules: Path, src: Path, tmp: Path, nanos: Long): (Result, Boolean) = {
    val end = System.nanoTime + nanos
    // Files that take too long are left out, one after the other; whoever sends more than a few gets no result.
    def again(files: List[String], slow: Map[String, String], tries: Int): (Result, Boolean) = {
      val dir = Files.createTempDirectory(tmp, f.language)
      val (result, code) = attempt(f, files, rules, src, dir, end - System.nanoTime)
      val more = if (code.contains(Slow.Exit)) Slow.read(dir.resolve("result")) else Nil
      clear(dir)
      if (more.nonEmpty) System.err.println(s"${f.language}: ${more.size} files take too long")
      val all = slow ++ more.map(_ -> Lost.Time)
      if (more.isEmpty) (result.copy(lost = result.lost ++ all), code.contains(0))
      else if (tries == 1) (Result.none.copy(lost = all), false)
      else again(files.filterNot(all.contains), all, tries - 1)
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
      System.err.println(s"${f.language}: ${code.fold("out of time")(c => s"ended with $c")}")
    (Result.read(result), code)
  }

  /** /tmp is small: what one language left there would be missing for the next. */
  private def clear(dir: Path): Unit =
    try scala.util.Using.resource(Files.walk(dir))(_.iterator.asScala.toList.reverse.foreach(Files.deleteIfExists(_)))
    catch { case _: java.io.IOException => }

  @volatile private var running: Option[Process] = None
  Runtime.getRuntime.addShutdownHook(new Thread(() => running.foreach(_.destroyForcibly())))
}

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
    val files = tmp.resolve(s"${f.language}.files")
    val result = tmp.resolve(s"${f.language}.json")
    Files.writeString(files, ujson.write(ujson.Arr.from(l.usable)))
    val millis = nanos / 1_000_000
    // This JVM's own flags, except those for its size: the child does the work (flow.args keeps this one small).
    val size = List("-Xmx", "-Xms", "-Xss", "-XX:MaxRAMPercentage", "-XX:TieredStopAtLevel", "-XX:+UseSerialGC", "-Dwarden.worker=")
    val flags = ManagementFactory.getRuntimeMXBean.getInputArguments.asScala.toList.filterNot(a => size.exists(a.startsWith))
    val worker = System.getProperty("warden.worker", "-XX:MaxRAMPercentage=70 -Xss64m").split(' ').toList.filter(_.nonEmpty)
    val command = List(Path.of(System.getProperty("java.home"), "bin", "java").toString) ++ flags ++ worker ++
      List("-cp", System.getProperty("java.class.path"), "warden.flow.Worker", f.language, rules.toString, src.toString,
        files.toString, result.toString, millis.toString)
    val b = new ProcessBuilder(command.asJava).inheritIO()
    // Joern reads settings from the environment; what it needs is here. Working directory: an empty one.
    b.environment.keySet.asScala.toList.filterNot(Set("PATH", "HOME", "LANG", "LC_ALL", "LD_LIBRARY_PATH")).foreach(b.environment.remove)
    b.environment.put("JOERN_MAX_CODE_LENGTH", "4000")
    b.environment.put("JAVASRC_FETCH_DEPENDENCIES", "no-fetch")
    b.directory(Files.createDirectory(tmp.resolve(f.language)).toFile)
    val p = b.start()
    // Rules end by themselves at the deadline; the graph doesn't, and a rule may be late by one step.
    val ended = p.waitFor(millis + 3000, TimeUnit.MILLISECONDS)
    if (!ended) { System.err.println(s"${f.language}: out of time"); p.destroyForcibly().waitFor() }
    val ran = ended && p.exitValue == 0
    if (ended && !ran) System.err.println(s"${f.language}: ended with ${p.exitValue}")
    (Result.read(result), ran)
  }
}

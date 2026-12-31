package warden.flow

import java.nio.file.{Files, Path}
import scala.jdk.CollectionConverters.*

/** warden-flow RULES SRC OUT: scans the tree SRC with the rules RULES/<language>.json and writes the SARIF OUT. */
object Main {
  def main(args: Array[String]): Unit = {
    if (args.length != 3) { System.err.println("usage: warden-flow RULES SRC OUT"); sys.exit(2) }
    val Array(rules, src, out) = args
    val walk = Files.walk(Path.of(src))
    val present = try walk.iterator.asScala.filter(Files.isRegularFile(_)).map(_.getFileName.toString)
      .collect { case n if n.contains('.') => n.substring(n.lastIndexOf('.') + 1) }.toSet finally walk.close()
    val specs = Frontends.all.map(f => f -> Spec.parse(Files.readString(Path.of(rules, f.language + ".json"))))
    val findings = specs.filter((f, _) => f.extensions.exists(present)).flatMap { (f, spec) =>
      val t0 = System.nanoTime
      val cpg = f.graph(src)
      try {
        import io.shiftleft.semanticcpg.language.*
        val read = cpg.file.name.toSet
        System.err.println(s"${f.language}: ${read.count(n => f.extensions.exists(e => n.endsWith("." + e)))} files, ${cpg.method.isExternal(false).size} methods, graph after ${(System.nanoTime - t0) / 1000000000} s")
        val engine = new Engine(cpg, spec)
        val found = spec.rules.flatMap(r => engine.run(r).map(f.language -> _))
        System.err.println(f"${f.language}: ${found.size} findings in ${(System.nanoTime - t0) / 1e9}%.1f s")
        found
      } finally cpg.close()
    }
    Files.writeString(Path.of(out), Sarif.render(specs.map((f, s) => f.language -> s), findings))
  }
}

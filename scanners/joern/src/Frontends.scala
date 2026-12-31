package warden.flow

import io.joern.dataflowengineoss.layers.dataflows.{OssDataFlow, OssDataFlowOptions}
import io.joern.x2cpg.X2Cpg
import io.joern.x2cpg.report.{Category, ScanReport}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, PropertyNames}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.layers.LayerCreatorContext

import java.nio.file.Path
import scala.collection.mutable
import scala.jdk.CollectionConverters.*

/** The graph of a language, and the files that aren't in it, or not as a whole: path -> [[Lost]]. */
case class Graph(cpg: Cpg, lost: Map[String, String])

/** Why a file wasn't (fully) analyzed; the names are the SARIF's. */
object Lost {
  val Parse = "parse_error"
  val Tool = "tool_error"
  val Large = "too_large"
  val Time = "timeout"
}

/** A language: which files are its, and how its code property graph is built.
  *
  * Joern's own entry points (createCpg) aren't used: they look for files themselves, and leave out what the author of
  * the upload can choose: everything below a directory with a pyvenv.cfg or a name that starts with a dot, Kotlin
  * files with "test", "build" or "target" anywhere in the path. They also read configuration and build files and can
  * start build tools. Here a frontend gets the list of files, reads nothing else of the upload, and starts nothing.
  */
trait Frontend {
  def language: String
  def extension: String

  /** The nodes of these files (relative to root), before any overlay. */
  protected def build(root: Path, files: List[String], report: ScanReport): Cpg

  /** Control flow, types and the call graph. */
  protected def overlays(cpg: Cpg): Unit = X2Cpg.applyDefaultOverlays(cpg)

  /** What the language needs between the call graph and the data flow. */
  protected def refine(cpg: Cpg, texts: SourceText): Unit = ()

  /** Files with a syntax error that Joern doesn't report. */
  protected def broken(cpg: Cpg): Iterator[String] = Iterator.empty

  /** Whether one file can be parsed at all: asked only after build crashed (a stack overflow, say). */
  protected def survives(root: Path, file: String): Boolean

  /** The graph with the layers that data flow needs. */
  final def graph(root: Path, files: List[String], spec: Spec): Graph = {
    var report = new ScanReport
    val (cpg, crashed) =
      try (build(root, files, report), Nil)
      catch {
        case e: OutOfMemoryError => throw e
        case e: Throwable =>
          val bad = files.filterNot(f => try survives(root, f) catch { case e: OutOfMemoryError => throw e; case _: Throwable => false })
          if (bad.isEmpty) throw e
          report = new ScanReport
          (build(root, files.filterNot(bad.toSet), report), bad)
      }
    new Names(cpg).createAndApply()
    overlays(cpg)
    refine(cpg, new SourceText(root, language))
    Dropped.methods.clear()
    // The rules' flows decide here, too: with Joern's own table every argument of an unknown call would reach every
    // other one, `cur.execute("… %s", (name,))` among them.
    val semantics = new LibrarySemantics(cpg, (Nil :: spec.rules.map(_.flows)).distinct.map(_ ++ spec.flows))
    new OssDataFlow(new OssDataFlowOptions(semantics = semantics)).run(new LayerCreatorContext(cpg))
    Graph(cpg, lost(cpg, files, report, crashed))
  }

  private def lost(cpg: Cpg, files: List[String], report: ScanReport, crashed: List[String]): Map[String, String] = {
    val r = mutable.Map[String, String]()
    val there = cpg.file.name.toSet
    // Joern's report says what it did, the graph what is in it; a file must be fine in both.
    val done = report.fileEntries.filter(e => e.parsed && e.cpgGenerated).map(_.path).toSet
    for (f <- files if !there(f) || !done(f)) r(f) = Lost.Tool
    if (!Dropped.methods.isEmpty)
      for (m <- cpg.method if Dropped.methods.contains(m.fullName)) r(m.filename) = Lost.Tool
    for (p <- report.allProblems; f <- p.file) p.category match {
      case Category.FileParse => r(f) = Lost.Parse
      case _ => r.getOrElseUpdate(f, Lost.Tool)
    }
    for (f <- crashed.iterator ++ broken(cpg)) r(f) = Lost.Parse
    val ours = files.toSet
    r.toMap.filter((f, _) => ours(f))
  }

  /** Runs a step for one file; a crash there costs that file, not the language. */
  protected def guarded(file: String, report: ScanReport)(step: => Unit): Unit =
    try {
      Watch.started.put(file, System.nanoTime)
      step
    } catch {
      case e: OutOfMemoryError => throw e
      case e: Throwable =>
        report.warn(Category.FileProcessing, "crashed", Some(file))
        report.updateReport(file, false, 0)
    } finally Watch.started.remove(file)
}

/** Kotlin's parser goes on after `fun ( {`, with a function whose name is null, and Joern's passes stop at that. */
private class Names(cpg: Cpg) extends CpgPass(cpg) {
  override def run(diff: DiffGraphBuilder): Unit = {
    def fix(nodes: Iterator[StoredNode], name: StoredNode => String, key: String): Unit =
      for (n <- nodes if name(n) == null) diff.setNodeProperty(n, key, "<none>")
    fix(cpg.method, { case m: Method => m.name }, PropertyNames.Name)
    fix(cpg.method, { case m: Method => m.fullName }, PropertyNames.FullName)
    fix(cpg.typeDecl, { case t: TypeDecl => t.name }, PropertyNames.Name)
    fix(cpg.typeDecl, { case t: TypeDecl => t.fullName }, PropertyNames.FullName)
    fix(cpg.parameter, { case p: MethodParameterIn => p.name }, PropertyNames.Name)
    fix(cpg.local, { case l: Local => l.name }, PropertyNames.Name)
    fix(cpg.member, { case m: Member => m.name }, PropertyNames.Name)
    fix(cpg.identifier, { case i: Identifier => i.name }, PropertyNames.Name)
  }
}

/** The files that are being worked on, and since when. A step can't be stopped from outside, only the process. */
object Watch {
  val started = new java.util.concurrent.ConcurrentHashMap[String, Long]

  def longerThan(nanos: Long): List[String] = {
    val now = System.nanoTime
    started.asScala.collect { case (f, t) if now - t > nanos => f }.toList.sorted
  }
}

object Frontends {
  val all: List[Frontend] = List(JavaFrontend, KotlinFrontend, PythonFrontend)

  /** What to add to a node's column so that the first one is 1. */
  def shift(language: String): Int = if (language == "kotlin") 1 else 0
}

package warden.flow

import io.joern.dataflowengineoss.passes.reachingdef.ReachingDefPass
import io.joern.x2cpg.X2Cpg
import io.joern.x2cpg.report.{Category, ScanReport}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, EdgeTypes, PropertyNames}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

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
  val Name = "name"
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

  /** The graph with the layers that data flow needs. One file must not cost the others anything, so what one makes
    * crash (a stack overflow in the parser, a case that a pass of Joern's didn't think of) is looked for and left out.
    */
  final def graph(root: Path, files: List[String], spec: Spec, log: String => Unit = _ => ()): Graph = {
    var last = System.nanoTime
    def done(phase: String): Unit = {
      log(f"$language: $phase, ${(System.nanoTime - last) / 1e9}%.1f s")
      last = System.nanoTime
    }
    def calls(some: List[String]): (Cpg, ScanReport) = {
      val report = new ScanReport
      val cpg = build(root, some, report)
      new Names(cpg).createAndApply()
      done("syntax")
      overlays(cpg)
      refine(cpg, new SourceText(root, language))
      new TypeRefs(cpg).createAndApply()
      done("calls and types")
      (cpg, report)
    }
    /** The files among these that crash it, by halves. Nil if it needs files of both halves. */
    def crashing(some: List[String]): List[String] =
      if (attempt(calls(some)._1.close()).isEmpty) Nil
      else if (some.size == 1) some
      else { val (a, b) = some.splitAt(some.size / 2); crashing(a) ++ crashing(b) }
    def withoutCrashing(some: List[String], out: List[String]): (Cpg, ScanReport, List[String]) = {
      var r: Option[(Cpg, ScanReport)] = None
      attempt { r = Some(calls(some)) } match {
        case None => (r.get._1, r.get._2, out)
        case Some(e) =>
          log(s"$language: ${Log.where(e)}")
          val (a, b) = some.splitAt(some.size / 2)
          val bad = if (some.size < 2) some else crashing(a) ++ crashing(b)
          if (bad.isEmpty) throw e
          withoutCrashing(some.filterNot(bad.toSet), out ++ bad)
      }
    }
    val (cpg, report, crashed) = withoutCrashing(files, Nil)
    Dropped.methods.clear()
    // The rules' flows decide here, too: with Joern's own table every argument of an unknown call would reach every
    // other one, `cur.execute("… %s", (name,))` among them.
    val semantics = new LibrarySemantics(cpg, (Nil :: spec.rules.map(_.flows)).distinct.map(_ ++ spec.flows))
    new DataFlow(cpg, semantics).createAndApply()
    done("data flow")
    Dropped.crashes.asScala.foreach(c => log(s"$language: crashed: $c"))
    Graph(cpg, lost(cpg, files, report, crashed))
  }

  /** What the step throws; a full heap is no matter of one file. */
  private def attempt(step: => Unit): Option[Throwable] =
    try { step; None }
    catch {
      case e: OutOfMemoryError => throw e
      case e: Throwable => Some(e)
    }

  private def lost(cpg: Cpg, files: List[String], report: ScanReport, crashed: List[String]): Map[String, String] = {
    val r = mutable.Map[String, String]()
    val there = cpg.file.name.toSet
    // Joern's report says what it did, the graph what is in it; a file must be fine in both.
    val done = report.fileEntries.filter(e => e.parsed && e.cpgGenerated).map(_.path).toSet
    val unparsed = report.fileEntries.filterNot(_.parsed).map(_.path).toSet
    for (f <- files if !there(f) || !done(f)) r(f) = if (unparsed(f)) Lost.Parse else Lost.Tool
    if (!Dropped.methods.isEmpty)
      for (m <- cpg.method if Dropped.methods.contains(m.fullName)) r(m.filename) = Lost.Tool
    for (p <- report.allProblems; f <- p.file) p.category match {
      case Category.FileParse => r(f) = Lost.Parse
      case _ => r.getOrElseUpdate(f, Lost.Tool)
    }
    for (f <- broken(cpg)) r(f) = Lost.Parse
    for (f <- crashed) r(f) = Lost.Tool
    val ours = files.toSet
    r.toMap.filter((f, _) => ours(f))
  }

  /** Runs a step for one file; a crash there costs that file, not the language. */
  protected def guarded(file: String, report: ScanReport)(step: => Unit): Unit =
    try Watch(file)(step)
    catch {
      case e: OutOfMemoryError => throw e
      case e: Throwable =>
        Dropped.crash(e)
        report.warn(Category.FileProcessing, "crashed", Some(file))
        report.updateReport(file, false, 0)
    }
}

/** Joern's data flow inside every method. */
private class DataFlow(cpg: Cpg, semantics: LibrarySemantics) extends ReachingDefPass(cpg)(using semantics) {
  protected def compute(diff: DiffGraphBuilder, m: Method): Unit = super.runOnPart(diff, m)

  override def runOnPart(diff: DiffGraphBuilder, m: Method): Unit = Watch(m.filename) {
    // Its own diff: what a method that crashes has added so far must not get into the graph.
    val own = Cpg.newDiffGraphBuilder
    try { compute(own, m); diff.absorb(own) }
    catch {
      case e: OutOfMemoryError => throw e
      case e: Throwable => Dropped.crash(e); Dropped.methods.add(m.fullName)
    }
  }
}

/** Joern's data flow asks every type reference for its type, and fails for the whole method if one has none. */
private class TypeRefs(cpg: Cpg) extends CpgPass(cpg) {
  override def run(diff: DiffGraphBuilder): Unit = {
    val bare = cpg.typeRef.filter(_._evalTypeOut.isEmpty).toList
    if (bare.nonEmpty) {
      val any = cpg.typ.fullNameExact("ANY").nextOption().getOrElse {
        val t = NewType().name("ANY").fullName("ANY").typeDeclFullName("ANY")
        diff.addNode(t)
        t
      }
      bare.foreach(diff.addEdge(_, any, EdgeTypes.EVAL_TYPE))
    }
  }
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
  private val started = new java.util.concurrent.ConcurrentHashMap[Thread, (String, Long)]

  def apply(file: String)(step: => Unit): Unit = {
    started.put(Thread.currentThread, (file, System.nanoTime))
    try step
    finally started.remove(Thread.currentThread)
  }

  def longerThan(nanos: Long): List[String] = {
    val now = System.nanoTime
    started.values.asScala.collect { case (f, t) if now - t > nanos => f }.toList.distinct.sorted
  }
}

object Frontends {
  val all: List[Frontend] = List(JavaFrontend, KotlinFrontend, PythonFrontend)

  /** What to add to a node's column so that the first one is 1. */
  def shift(language: String): Int = if (language == "kotlin") 1 else 0
}

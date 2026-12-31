// Adapted from Joern 4.0.708, dataflowengineoss/queryengine/{Engine,TaskSolver,HeldTaskCompletion}.scala
// (https://github.com/joernio/joern, by the Joern contributors, Apache License 2.0: ../LICENSE.joern).
//
// Changed: the search stops at `clean` nodes, so a flow that a check or a conversion ends doesn't hide another way
// from the same source to the same sink (Joern keeps one path per pair, and filtering paths afterwards loses the
// other one); it has a deadline; and what it couldn't finish is reported, where Joern logs a warning and goes on.
package warden.flow

import io.joern.dataflowengineoss.queryengine.*
import io.joern.dataflowengineoss.queryengine.Engine.*
import io.joern.dataflowengineoss.semanticsloader.{FlowPath, ParameterNode, Semantics}
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.util.concurrent.{ExecutorCompletionService, Executors, TimeUnit}
import scala.collection.mutable

/** Paths, each from a source to a sink, and whether the search ended on its own. */
case class Found(paths: List[Vector[PathElement]], complete: Boolean)

/** One search, backwards from `sinks` to `sources`, until System.nanoTime reaches `deadline`. `stored`: for a use of an
  * object's field, the values that other methods store in it.
  */
class Search(semantics: Semantics, clean: Long => Boolean, deadline: Long, stored: Map[Long, List[CfgNode]] = Map.empty) {
  import Search.*

  // Joern's own limits count calls per parameter and new tasks per call. They are hit by any widely used helper, so
  // they are set high; the deadline is the limit that matters.
  private val context = EngineContext(semantics, EngineConfig(maxArgsToAllow = 10_000, maxOutputArgsExpansion = 10_000))
  private val table = mutable.Map[TaskFingerprint, List[TableEntry]]()
  private val started = mutable.HashSet[TaskFingerprint]()
  private val held = mutable.Buffer[ReachableByTask]()
  private var complete = true

  private def late = System.nanoTime - deadline >= 0

  def run(sinks: List[CfgNode], sources: Set[CfgNode]): Found = {
    val pool = Executors.newWorkStealingPool()
    val done = new ExecutorCompletionService[TaskSummary](pool)
    var running = 0
    def submit(tasks: Iterable[ReachableByTask]): Unit = tasks.foreach { t =>
      if (started.add(t.fingerprint)) { running += 1; done.submit(() => new Solver(t, sources).solve()) }
      else held += t
    }
    try {
      submit(sinks.map(s => ReachableByTask(List(TaskFingerprint(s, List(), 0)), Vector())))
      while (running > 0) {
        val next = done.poll(math.max(0L, deadline - System.nanoTime), TimeUnit.NANOSECONDS)
        if (next == null) { complete = false; running = 0 }
        else {
          running -= 1
          try {
            val r = next.get
            submit(r.followupTasks)
            for ((k, es) <- r.tableEntries.groupBy(_._1)) add(k, es.map(_._2).toList)
          } catch {
            // The deadline inside a task, or a crash (StackOverflowError): what the others found stands.
            case e: java.util.concurrent.ExecutionException =>
              if (e.getCause.isInstanceOf[OutOfMemoryError]) throw e.getCause
              complete = false
          }
        }
      }
    } finally pool.shutdownNow()
    completeHeld()
    Found(sinks.flatMap(s => table.getOrElse(TaskFingerprint(s, List(), 0), Nil)).map(_.path), complete)
  }

  private def add(key: TaskFingerprint, entries: List[TableEntry]): Unit =
    table.updateWith(key)(old => Some(old.getOrElse(Nil) ++ entries))

  /** A task that was asked for a second time waits here. Its results are those of the first one, with its own way to
    * the sink appended; that may give new results for other waiting tasks, so it is repeated until nothing changes.
    */
  private def completeHeld(): Unit = {
    for (k <- table.keys.toList) table(k) = shortestPerPair(table(k))
    val tasks = held.distinct.sortBy(t => (t.fingerprint.sink.id, t.fingerprint.callSiteStack.map(_.id).mkString("|"), t.callDepth)).toList
    val seen = mutable.Map[ReachableByTask, Set[(TaskFingerprint, TableEntry)]]()
    var changed = tasks.map(_.fingerprint).toSet
    while (changed.nonEmpty) {
      val fresh = tasks.filter(t => changed(t.fingerprint)).flatMap { t =>
        if (late) { complete = false; Nil }
        else {
          val all = resultsOfHeld(t).toSet
          val more = all -- seen.getOrElse(t, Set.empty)
          seen(t) = all
          more
        }
      }
      changed = fresh.map(_._1).toSet
      for ((k, es) <- fresh.groupBy(_._1)) table(k) = shortestPerPair(table.getOrElse(k, Nil) ++ es.map(_._2))
    }
  }

  private def resultsOfHeld(t: ReachableByTask): List[(TaskFingerprint, TableEntry)] =
    for {
      r <- table.getOrElse(t.fingerprint, Nil)
      parent <- t.taskStack.dropRight(1)
      stop = t.initialPath.indexWhere(x => x.node == parent.sink && x.callSiteStack == parent.callSiteStack) + 1
      path = r.path ++ t.initialPath.take(stop)
      if path.distinctBy(x => (x.node, x.callSiteStack, x.isOutputArg, x.outEdgeLabel)).size == path.size
    } yield (parent, TableEntry(path))

  /** Solves one task: from its sink backwards, inside one method, up to parameters, results and output arguments. */
  private final class Solver(task: ReachableByTask, sources: Set[CfgNode]) {
    private given Semantics = semantics
    private val jumps = mutable.ListBuffer[ReachableByTask]()
    private val known = mutable.Map[CfgNode, Vector[ReachableByResult]]()

    def solve(): TaskSummary = {
      val found = results(Vector(PathElement(task.sink, task.callSiteStack))).map(r => r.copy(
        taskStack = r.taskStack.dropRight(1) :+ r.fingerprint.copy(callDepth = task.callDepth), path = r.path ++ task.initialPath))
      val (partial, whole) = found.partition(_.partial)
      TaskSummary(whole.flatMap(entries), new TaskCreator(context).createFromResults(partial).filterNot(aroundCode) ++ jumps)
    }

    private def entries(r: ReachableByResult) = r.taskStack.map { parent =>
      (parent, TableEntry(r.path.takeWhile(_.node != parent.sink) :+ PathElement(parent.sink, parent.callSiteStack)))
    }

    private def results(path: Vector[PathElement]): Vector[ReachableByResult] = {
      if (late) throw Late
      val node = path.head.node.asInstanceOf[CfgNode]
      def whole = ReachableByResult(task.taskStack, path)
      def outArg = Vector(ReachableByResult(task.taskStack,
        PathElement(node, task.callSiteStack, isOutputArg = true) +: path.tail, partial = true))
      def parents = shortestResults(expandIn(node, path, task.callSiteStack).filter(p => reachesResult(p.node, node) && !partOf(p.node, node)).flatMap { p =>
        known.get(p.node.asInstanceOf[CfgNode]) match {
          case Some(rs) => rs.map { r =>
              val stop = r.path.indexWhere(x => x.node == p.node && x.callSiteStack == p.callSiteStack)
              r.copy(path = r.path.take(math.max(stop, 0)) ++ (p +: path))
            }
          case None => results(p +: path)
        }
      })
      // Another method stored it: any caller of that method can have given the value, whoever called this one. No
      // deeper than calls, or two fields that are assigned to each other would never end.
      if (!clean(node.id) && task.callDepth < context.config.maxCallDepth) for (from <- stored.getOrElse(node.id, Nil))
        jumps += ReachableByTask(task.taskStack :+ TaskFingerprint(from, List(), task.callDepth + 1), path ++ task.initialPath)
      val rs = node match {
        case n if clean(n.id) => Vector()
        case n: MethodParameterIn if sources(n) => Vector(whole, whole.copy(partial = true)) ++ parents
        case n if sources(n) => whole +: parents
        case _: MethodParameterIn => Vector(whole.copy(partial = true))
        case c: Call if isCallToInternalMethodWithoutSemantic(c) && !cameFrom(c, path) => outArg
        case a: Expression if path.size > 1 && a.inCall.exists(isCallToInternalMethodWithoutSemantic) &&
              !a.inCall.nextOption().exists(cameFrom(_, path)) => outArg
        case _: MethodRef => outArg
        case _ => parents
      }
      known.updateWith(node)(old => Some(old.getOrElse(Vector()) ++ rs))
      rs
    }

    /** Whether a call's result holds what its argument holds. Joern asks only whether the argument is used at all, and
      * every argument is: it keeps its own value.
      */
    private def reachesResult(from: AstNode, to: CfgNode): Boolean = (from, to) match {
      case (a: Expression, c: Call) if a.inCall.exists(_ == c) =>
        val known = semanticsForCall(c)
        known.isEmpty || known.exists(_.mappings.exists {
          case FlowPath.PassThroughMapping => a.argumentIndex != 0
          case FlowPath.FlowMapping(x: ParameterNode, y: ParameterNode) => y.index == -1 && y.name.isEmpty &&
              (if (a.argumentName.isDefined && x.name.isDefined) x.name == a.argumentName else x.index == a.argumentIndex)
          case _ => false
        })
      case _ => true
    }

    /** Joern goes on at every argument of a call to an interface's method, as for a library, next to the code of its
      * implementations in the upload. Only that code counts, and LibrarySemantics has nothing for such a method.
      */
    private def aroundCode(t: ReachableByTask): Boolean = t.callDepth == task.callDepth && (t.sink match {
      case a: Expression => a.inCall.exists(c => methodsForCall(c).exists(m => !m.isExternal && m.start.isStub.nonEmpty && semantics.forMethod(m).isEmpty))
      case _ => false
    })

    /** Reading `request.args` doesn't put request data into everything else that `request` holds. And Python's `self.x`
      * says nothing about the other fields of self: what other methods read from it is in `stored`.
      */
    private def partOf(part: StoredNode, whole: CfgNode): Boolean = part match {
      case c: Call if c.name == Operators.fieldAccess && (sources(c) || whole.code == "self") => whole match {
          case _: Identifier | _: Call => c.code.startsWith(whole.code + ".")
          case _ => false
        }
      case _ => false
    }

    private def cameFrom(call: Call, path: Vector[PathElement]): Boolean = path.lift(1).map(_.node) match {
      case Some(x: MethodReturn) => methodsForCall(call).contains(x.method)
      case Some(x: MethodParameterIn) => methodsForCall(call).contains(x.method)
      case _ => false
    }
  }
}

object Search {
  private object Late extends RuntimeException(null, null, false, false)

  private def ends(p: Vector[PathElement]) =
    ((p.head.node, p.head.callSiteStack, p.head.isOutputArg), (p.last.node, p.last.callSiteStack, p.last.isOutputArg))

  /** Shortest first (Joern keeps the longest path: more to read, and more to copy), then by node ids. */
  private val order: Ordering[Vector[PathElement]] = (a, b) =>
    if (a.size != b.size) a.size.compare(b.size)
    else a.iterator.zip(b.iterator).map((x, y) => x.node.id.compare(y.node.id)).find(_ != 0).getOrElse(0)

  private def shortestPerPair(l: List[TableEntry]): List[TableEntry] =
    if (l.sizeIs <= 1) l else l.groupBy(e => ends(e.path)).values.map(_.minBy(_.path)(using order)).toList

  private def shortestResults(l: Vector[ReachableByResult]): Vector[ReachableByResult] =
    if (l.sizeIs <= 1) l
    else l.groupBy(r => (ends(r.path), r.partial, r.callDepth)).values.map(_.minBy(_.path)(using order)).toVector
}

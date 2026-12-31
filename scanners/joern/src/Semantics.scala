package warden.flow

import io.joern.dataflowengineoss.DefaultSemantics
import io.joern.dataflowengineoss.semanticsloader.FlowPath.{FlowMapping, PassThroughMapping}
import io.joern.dataflowengineoss.semanticsloader.{FlowPath, FlowSemantic, ParameterNode, Semantics}
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Method}
import io.shiftleft.semanticcpg.language.*

import java.util.concurrent.ConcurrentHashMap

/** What a call to code outside the upload does with its arguments: first the rules' `flows`, then Joern's own table
  * (operators and a few library functions), then a guess for all the others: every argument and the receiver reach
  * the result, and the arguments reach the receiver (a builder). Joern's guess is wider: each argument would also
  * reach every other one, so `lib.run(request, "constant"); exec("constant")` would be reported.
  *
  * @param tables lists of flows, each in the order in which they are tried. For the graph those of all rules: an edge
  *               that isn't in it can't be followed later. For one rule only its own.
  */
class LibrarySemantics(cpg: Cpg, tables: List[List[Flow]]) extends Semantics {
  private val joern = DefaultSemantics()
  joern.initialize(cpg)
  private val known = new ConcurrentHashMap[Long, Option[FlowSemantic]]

  // Not for a method with a body in the upload: its real flows are followed.
  private def opaque(m: Method) = m.isExternal || m.start.isStub.nonEmpty

  // An interface's method: Joern's linker found an implementation in the upload, and its real flows are followed.
  private def implemented(m: Method) = !m.isExternal && m._callIn.collect { case c: Call => c }
    .exists(_._callOut.exists { case o: Method => o.id != m.id && o.name == m.name && !opaque(o); case _ => false })

  def forMethod(m: Method): Option[FlowSemantic] = known.computeIfAbsent(m.id, _ =>
    if (!opaque(m)) joern.forMethod(m)
    else {
      val all = tables.map(t => t.find(f => f.method.forall(_.matches(m.fullName)) && f.name.forall(_.matches(m.name))) match {
        case Some(f) => Some(mappings(m, f.flows))
        case None => joern.forMethod(m).map(_.mappings)
          .orElse(Option.when(!implemented(m))(mappings(m, if (m.name.startsWith("<operator")) LibrarySemantics.operator else LibrarySemantics.guess)))
      })
      Option.when(all.exists(_.isDefined))(FlowSemantic(m.fullName, all.flatten.flatten.distinct))
    })

  private def mappings(m: Method, flows: List[(Int, Int)]): List[FlowPath] = {
    val each = (m.parameter.index.toList ++ (0 to 6)).distinct.filter(_ >= 0)
    // What isn't named as a target still holds after the call what it held before.
    each.map(i => FlowMapping(i, i)) ++ keywords(m).map(k => FlowMapping(k, k)) ++ flows.flatMap {
      case (Flow.Any, -1) => PassThroughMapping :: each.map(FlowMapping(_, -1)) // the former for keywords
      case (Flow.Any, Flow.Any) => Nil
      case (Flow.Any, to) => each.map(FlowMapping(_, to))
      case (from, to) => List(FlowMapping(from, to))
    }
  }.distinct

  private def keywords(m: Method) =
    m._callIn.collect { case c: Call => c.argument.flatMap(a => a.argumentName.map(n => ParameterNode(a.argumentIndex, n))) }.flatten.toList.distinct
}

object LibrarySemantics {
  private val guess = List((Flow.Any, -1), (Flow.Any, 0))

  /** Operators that Joern's table lacks (==, <, Python's `in`): without this, `x == o.y` puts x into o. */
  private val operator = List((Flow.Any, -1))
}

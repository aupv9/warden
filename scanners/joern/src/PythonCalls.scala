package warden.flow

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, EdgeTypes, EvaluationStrategies, PropertyNames}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

/** Gives every call whose callee isn't known a callee of its own name. In Joern's graph they all call the one method
  * "<unknownFullName>", so that what `x.append(y)` does couldn't be told from what `x.execute(y)` does.
  */
class PythonCalls(cpg: Cpg) extends CpgPass(cpg) {
  import PythonCalls.Unknown

  override def run(diff: DiffGraphBuilder): Unit =
    for ((name, calls) <- cpg.call.filter(c => c.methodFullName == Unknown && c.name.nonEmpty && !c.name.startsWith("<")).toList.groupBy(_.name)) {
      val full = s"$Unknown.$name"
      val method = NewMethod().name(name).fullName(full).isExternal(true).order(1)
      diff.addNode(method)
      def child(n: NewNode): Unit = { diff.addNode(n); diff.addEdge(method, n, EdgeTypes.AST) }
      val last = calls.iterator.flatMap(_.argument.argumentIndex).foldLeft(0)(math.max)
      for (i <- 0 to last) {
        val in = NewMethodParameterIn().name(s"p$i").code(s"p$i").index(i).order(i)
          .evaluationStrategy(EvaluationStrategies.BY_REFERENCE).typeFullName("ANY")
        val out = NewMethodParameterOut().name(s"p$i").code(s"p$i").index(i).order(i)
          .evaluationStrategy(EvaluationStrategies.BY_REFERENCE).typeFullName("ANY")
        child(in)
        child(out)
        diff.addEdge(in, out, EdgeTypes.PARAMETER_LINK)
      }
      child(NewBlock().order(last + 1))
      child(NewMethodReturn().code("RET").evaluationStrategy(EvaluationStrategies.BY_VALUE).typeFullName("ANY").order(last + 2))
      for (c <- calls) {
        c.outE(EdgeTypes.CALL).foreach(diff.removeEdge)
        diff.setNodeProperty(c, PropertyNames.MethodFullName, full)
        diff.addEdge(c, method, EdgeTypes.CALL)
      }
    }
}

object PythonCalls {
  val Unknown = "<unknownFullName>"
}

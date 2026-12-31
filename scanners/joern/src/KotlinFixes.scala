package warden.flow

import io.joern.x2cpg.layers.{Base, CallGraph, ControlFlow, TypeRelations}
import io.shiftleft.codepropertygraph.generated.{Cpg, DispatchTypes, EdgeTypes, EvaluationStrategies, PropertyNames}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.layers.LayerCreatorContext

/** `x.let { f(it) }` where the type of x isn't known (every framework type, as no jars are on the class
  * path): Joern gives the lambda no parameter `it`, and takes the call for a static one, so that data
  * doesn't get from x into the lambda. Runs before the overlays, which make the parameters' OUT nodes. */
class ImplicitLambdaParameter(cpg: Cpg) extends CpgPass(cpg) {
  override def run(b: DiffGraphBuilder): Unit = {
    cpg.method.filter(m => m.name != null && m.name.startsWith("<lambda>") && m.parameter.isEmpty).foreach { m =>
      val uses = m.ast.isIdentifier.nameExact("it").filter(i => i._refOut.isEmpty).l
      if (uses.nonEmpty) {
        val p = NewMethodParameterIn().name("it").code("it").index(1).order(1).isVariadic(false)
          .evaluationStrategy(EvaluationStrategies.BY_REFERENCE).typeFullName("ANY").lineNumber(m.lineNumber)
        b.addNode(p)
        b.addEdge(m, p, EdgeTypes.AST)
        uses.foreach(b.addEdge(_, p, EdgeTypes.REF))
      }
    }
    cpg.call.filter(c => c.dispatchType == DispatchTypes.STATIC_DISPATCH && c.argument.isMethodRef.nonEmpty).foreach { c =>
      c.argument.argumentIndex(0).headOption.foreach { r =>
        b.setNodeProperty(c, PropertyNames.DispatchType, DispatchTypes.DYNAMIC_DISPATCH)
        if (c.receiver.isEmpty) b.addEdge(c, r, EdgeTypes.RECEIVER)
      }
    }
  }
}

/** `val id = call.parameters["id"] ?: return`: the control flow graph has no way from the left side to
  * what follows, as if every call returned here, so everything below it is dead code. */
class ElvisWithJump(cpg: Cpg) extends CpgPass(cpg) {
  override def run(b: DiffGraphBuilder): Unit =
    cpg.call.nameExact("<operator>.elvis").foreach { c =>
      for (left <- c.argument.argumentIndex(1).collectAll[CfgNode].headOption if !left._cfgOut.contains(c)) b.addEdge(left, c, EdgeTypes.CFG)
    }
}

object KotlinFixes {
  def overlays(cpg: Cpg): Unit = {
    new ImplicitLambdaParameter(cpg).createAndApply()
    val ctx = new LayerCreatorContext(cpg)
    new Base().run(ctx)
    val cf = ControlFlow.passes(cpg)
    cf.next().createAndApply()            // the control flow graph
    new ElvisWithJump(cpg).createAndApply()
    cf.foreach(_.createAndApply())        // dominators and control dependence
    new TypeRelations().run(ctx)
    new CallGraph().run(ctx)
  }
}

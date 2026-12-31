package warden.flow

import io.joern.dataflowengineoss.language.*
import io.joern.dataflowengineoss.queryengine.EngineContext
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.util.matching.Regex

case class Step(file: String, line: Int)
case class Finding(rule: Rule, steps: List[Step]) // the last step is the dangerous call

/** Runs a language's rules on its graph. */
class Engine(cpg: Cpg, spec: Spec) {
  private given EngineContext = EngineContext()

  private def ok(re: Option[Regex], text: => String) = re.forall(_.matches(text))
  private def anyOf(re: Option[Regex], texts: => Iterator[String]) = re.forall(r => texts.exists(r.matches))

  private def calls(m: Matcher): List[Call] =
    cpg.call.filter(c =>
      ok(m.name, c.name) && ok(m.method, c.methodFullName) && ok(m.code, c.code) &&
        ok(m.typeName, receiverType(c)) && m.notType.forall(r => !r.matches(receiverType(c)))
    ).l

  private def receiverType(c: Call): String =
    c.argument.argumentIndex(0).headOption.collect {
      case i: Identifier => i.typeFullName
      case x: Call => x.typeFullName
    }.getOrElse("")

  private def sources(m: Matcher): List[CfgNode] = m.kind match {
    case "call" => calls(m)
    case "param" =>
      cpg.parameter.filter(p =>
        ok(m.name, p.name) && ok(m.method, p.method.fullName) && ok(m.typeName, p.typeFullName) &&
          m.notType.forall(r => !r.matches(p.typeFullName)) &&
          anyOf(m.annotation, p.annotation.name) && anyOf(m.methodAnnotation, p.method.annotation.name)
      ).l
    case "field" => cpg.call.nameExact("<operator>.fieldAccess").filter(c => ok(m.code, c.code)).l
  }

  private def sinks(m: Matcher): List[CfgNode] =
    calls(m).flatMap(c => c.argument.filter(a => if (m.args.isEmpty) a.argumentIndex > 0 else m.args.contains(a.argumentIndex)).collectAll[CfgNode].l)

  private def step(n: StoredNode): Option[Step] = n match {
    case c: CfgNode => for (f <- c.file.name.headOption; l <- c.lineNumber) yield Step(f, l)
    case _ => None
  }

  def run(rule: Rule): List[Finding] = {
    val src = (spec.sources ++ rule.sources).flatMap(sources)
    val clean = (spec.sanitizers ++ rule.sanitizers).flatMap(calls).map(_.id).toSet
    if (src.isEmpty) return Nil
    rule.sinks.flatMap(sinks).iterator.reachableByFlows(src.iterator).l
      .filterNot(_.elements.exists(e => clean(e.id)))
      .flatMap { p =>
        val steps = p.elements.flatMap(step)
        val short = steps.zipAll(steps.drop(1), null, null).collect { case (a, b) if a != b => a }
        Option.when(short.nonEmpty)(Finding(rule, short))
      }
      // One finding per place: the shortest way there.
      .groupBy(f => f.steps.last).values.map(_.minBy(_.steps.size)).toList
      .sortBy(f => (f.steps.last.file, f.steps.last.line))
  }
}

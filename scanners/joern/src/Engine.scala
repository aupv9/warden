package warden.flow

import io.joern.dataflowengineoss.queryengine.{PathElement, SourcesToStartingPoints}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, Operators}
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** A place in a file; columns count from 1 (0 = unknown). */
case class Step(file: String, line: Int, column: Int = 0)

/** A flow. The last step is the dangerous place, `call` its name ("" for a returned value). */
case class Finding(rule: Rule, steps: List[Step], call: String)

/** The findings of a rule, and whether it looked at everything. */
case class Outcome(findings: List[Finding], complete: Boolean)

/** Runs a language's rules on its graph. `text` reads a line range of a file of the upload (for what the graph
  * doesn't hold), `pythonic` says that decorators are calls. */
class Engine(cpg: Cpg, spec: Spec, texts: SourceText) {
  import Engine.*

  private val python = spec.language == "python"
  private val calls: Vector[Call] = cpg.call.toVector
  private lazy val byName: Map[String, Vector[Call]] = calls.groupBy(_.name)
  private lazy val typeDecls: Map[String, TypeDecl] = cpg.typeDecl.map(t => t.fullName -> t).toMap
  private val checks = new Checks(cpg, spec.language, spec.exits)
  private lazy val stored = if (python) PythonFields(cpg) else Map.empty[Long, List[CfgNode]]
  private val filled = mutable.HashMap[String, Pat]()

  // The conditions, one matcher at a time

  private def matching(m: Matcher): Vector[Call] = {
    // The name decides most often, and there are far fewer names than calls.
    val named = if (m.name.isEmpty) calls else byName.iterator.filter((n, _) => m.name(n)).flatMap(_._2).toVector
    named.filter(c =>
      m.method(c.methodFullName) && m.code(c.code) && m.typeName(receiverType(c)) && inClass(m, c) &&
        m.where.forall((a, p) => c.argument.exists(x => isArg(x, a) && p.matches(x.code))) &&
        !m.notWhere.exists((a, p) => c.argument.exists(x => isArg(x, a) && p.matches(x.code))))
  }

  private def receiverType(c: Call): String = {
    val t = c.argument.find(_.argumentIndex == 0).map {
      case i: Identifier => i.typeFullName
      case x: Call => x.typeFullName
      case x: MethodRef => x.typeFullName
      case x: TypeRef => x.typeFullName
      case _ => ""
    }.getOrElse("")
    if (t.nonEmpty && t != "ANY" && !t.startsWith("<unresolved")) t
    else {
      val callee = c.methodFullName.takeWhile(_ != ':') // Java and Kotlin: "a.B.run:void(java.lang.String)"
      if (python || !callee.contains('.')) t else callee.substring(0, callee.lastIndexOf('.'))
    }
  }

  private def ofMethod(m: Matcher, method: Method, parameter: Option[String]): Boolean = {
    def decorators = if (python) decoratorsOf(method.fullName) else method.annotation.name.toList
    def pat(s: String) = filled.getOrElseUpdate(s, new Pat(s))
    def fill(s: Option[String]) = s.map(x => pat(x.replace("{name}", java.util.regex.Pattern.quote(parameter.getOrElse("")))))
    val (yes, no) = m.methodAnnotation
    Cond(fill(yes), fill(no)).any(decorators) &&
      m.classAnnotation.any(classOf(method).toList.flatMap(t => if (python) decoratorsOf(t.fullName) else t.annotation.name.toList)) &&
      m.base.any(classOf(method).toList.flatMap(bases))
  }

  private def classOf(m: Method): Option[TypeDecl] = {
    var n: Option[AstNode] = m._astIn.collectFirst { case a: AstNode => a }
    while (n.exists(!_.isInstanceOf[TypeDecl])) n = n.get._astIn.nextOption().collect { case a: AstNode => a }
    // Python: the class's body is a method between the two; a nested function belongs to no class.
    n.collect { case t: TypeDecl => t }
  }

  private val basesOf = mutable.HashMap[Long, List[String]]()
  private def bases(t: TypeDecl): List[String] = basesOf.getOrElseUpdate(t.id, {
    val names = mutable.LinkedHashSet[String]()
    var todo = List(t)
    while (todo.nonEmpty) {
      val next = todo.flatMap(_.inheritsFromTypeFullName).filter(names.add)
      todo = next.flatMap(typeDecls.get)
    }
    names.toList.flatMap(n => List(n, n.split("[.:]").last)).distinct
  })

  /** Python's decorators: `@app.route("/x")` is a call that gets the function, `app.route("/x")(def f(...))`. */
  private lazy val decorators: Map[String, List[String]] = if (!python) Map.empty else {
    val refs = cpg.methodRef.map(r => (r.methodFullName, r: Expression)) ++ cpg.typeRef.map(r => (r.typeFullName, r: Expression))
    refs.flatMap { (name, ref) =>
      Iterator.unfold(ref: Expression)(e => e._astIn.nextOption().collect {
        case c: Call if !c.name.startsWith("<operator") && c.argument.size <= 2 && c.argument.exists(_.id == e.id) => (c, c)
      }).map(c => name -> decoratorText(c))
    }.toList.distinct.groupMap(_._1)(_._2)
  }
  private def decoratorText(c: Call): String = {
    val inner = c.argument.toList.sortBy(-_.argumentIndex).headOption.map(_.code).getOrElse("")
    val cut = c.code.length - inner.length - 2
    if (inner.nonEmpty && c.code.endsWith(s"($inner)")) c.code.take(cut) else c._receiverOut.collectFirst { case e: Expression => e.code }.getOrElse(c.name)
  }
  private def decoratorsOf(fullName: String) = decorators.getOrElse(fullName, Nil)

  private def parameters(m: Matcher): Vector[MethodParameterIn] =
    cpg.parameter.filter(p =>
      m.name(p.name) && m.typeName(p.typeFullName) && m.annotation.any(p.annotation.name.toList) &&
        m.method(p.method.fullName) && ofMethod(m, p.method, Some(p.name)) &&
        m.beside.forall(b => p.method.parameter.exists(o => o.id != p.id && b.matches(o.name))) &&
        m.code(if (python) texts.parameter(p) else p.code)
    ).toVector

  private def inClass(m: Matcher, c: Call) = m.base.isEmpty || m.base.any(classOf(c.method).toList.flatMap(bases))

  private def fields(m: Matcher): Vector[Call] =
    byName.getOrElse(Operators.fieldAccess, Vector()).filter(c => inClass(m, c) &&
      m.code(c.code) && m.name(c.argument.collectFirst { case f: FieldIdentifier => f.canonicalName }.getOrElse("")) &&
        m.typeName(c.argument.collectFirst { case i: Identifier => i.typeFullName; case x: Call => x.typeFullName }.getOrElse("")))

  private def sources(m: Matcher): Vector[CfgNode] = m.kind match {
    case "call" => matching(m)
    case "param" => parameters(m)
    case "field" => fields(m)
  }

  /** Whether a call with a source text that `p` matches is in the same class as the node (Python: the same file). */
  private def beside(n: CfgNode, p: Pat): Boolean = {
    def around(x: CfgNode): Any = if (python) x.file.name.nextOption() else classOf(x.method).map(_.id)
    besides.getOrElseUpdate(p, calls.filter(c => p.matches(c.code)).map(around).toSet)(around(n))
  }
  private val besides = mutable.HashMap[Pat, Set[Any]]()

  /** The dangerous arguments, each with its call. */
  private def sinks(m: Matcher): Vector[(CfgNode, Option[Call])] =
    reached(m).filterNot((n, _) => m.without.exists(beside(n, _)))

  private def reached(m: Matcher): Vector[(CfgNode, Option[Call])] = m.kind match {
    case "call" => matching(m).flatMap(c => c.argument.toList
        .filter(a => if (m.args.isEmpty) a.argumentIndex != 0 else m.args.exists(isArg(a, _)))
        .filter(a => !a.isInstanceOf[Literal] && m.argCode(a.code)).map(a => (a, Some(c))))
    case "return" => cpg.method.isExternal(false).filter(x =>
        m.name(x.name) && m.method(x.fullName) && m.typeName(x.methodReturn.typeFullName) && ofMethod(m, x, None)
      ).flatMap(_.methodReturn.toReturn).filter(r => m.code(r.code)).map(r => (r: CfgNode, None)).toVector
  }

  // What is the same for all rules

  /** Counts what a match had to give up on, so that the rules that use it are incomplete. */
  private def watched[T](f: => T): (T, Boolean) = {
    val before = Pat.overruns.get
    val r = f
    (r, Pat.overruns.get == before)
  }

  private def guardsOf(ms: List[Matcher]) = ms.flatMap(m => matching(m).map(c => (c, m.args, m.after)))
  private def startingPoints(ms: List[Matcher]) = {
    val found = ms.flatMap(sources).distinctBy(_.id)
    if (found.isEmpty) Nil else SourcesToStartingPoints.sourceTravsToStartingPoints(found.iterator)
  }

  // An empty flow means "the result isn't the data"; for a callee without a name in the graph (Python) the call says it.
  private def noResult(flows: List[Flow]) = flows.filter(_.flows.isEmpty)
    .flatMap(f => (f.name match {
      case Some(n) => byName.iterator.filter((x, _) => n.matches(x)).flatMap(_._2)
      case None => calls.iterator
    }).filter(c => f.method.forall(_.matches(c.methodFullName)))).filterNot(callsInternal)
  private def callsInternal(c: Call) = c._callOut.exists { case m: Method => !m.isExternal; case _ => false }

  private lazy val ((commonSources, commonClean), commonFine) = watched {
    val clean = mutable.HashSet[Long]()
    clean ++= spec.sanitizers.flatMap(matching).map(_.id)
    clean ++= noResult(spec.flows).map(_.id)
    if (python) clean ++= PythonCounters(cpg)
    for (t <- spec.safeTypes) {
      clean ++= cpg.parameter.filter(n => t.matches(n.typeFullName)).id
      // Python's variables have no type, and Joern guesses: one `x = 0` makes an int of every x in the function.
      if (!python) {
        clean ++= cpg.identifier.filter(n => t.matches(n.typeFullName)).id
        clean ++= calls.filter(n => t.matches(n.typeFullName)).map(_.id)
      }
    }
    clean ++= checks.clean(guardsOf(spec.guards))
    (startingPoints(spec.sources), clean)
  }

  // One rule

  def run(rule: Rule, deadline: Long): Outcome = {
    val cut = Dropped.searches.get
    val (found, fine) = watched {
      val starts = (if (rule.sharedSources) commonSources else Nil) ++ startingPoints(rule.sources)
      // Sinks with guards of their own are a search of their own: a check that is right for one is wrong for another.
      val groups = rule.sinks.groupBy(_.guards).toList.sortBy((_, ms) => rule.sinks.indexOf(ms.head))
        .map((guards, ms) => (guards, ms.flatMap(sinks).distinctBy(_._1.id))).filter(_._2.nonEmpty)
      if (starts.isEmpty || groups.isEmpty) Nil
      else {
        val own = mutable.HashSet[Long]()
        own ++= rule.sanitizers.flatMap(matching).map(_.id)
        own ++= noResult(rule.flows).map(_.id)
        own ++= checks.clean(guardsOf(rule.guards))
        rule.safePrefix.foreach(p => own ++= checks.behindPrefix(p))
        val semantics = new LibrarySemantics(cpg, List(rule.flows ++ spec.flows))
        val from = starts.map(_.startingPoint).toSet
        for ((guards, targets) <- groups) yield {
          val here = checks.clean(guardsOf(guards))
          // A source that is clean for this rule doesn't start a flow.
          val clean = (id: Long) => commonClean(id) || own(id) || here(id)
          new Search(semantics, clean, deadline, stored).run(targets.map(_._1).sortBy(_.id), from) ->
            targets.collect { case (n, Some(c)) => n.id -> c }.toMap
        }
      }
    }
    val findings = found.flatMap((f, callOf) => f.paths.flatMap(finding(rule, _, callOf)))
      // One finding per place: the shortest way there.
      .groupBy(f => (f.steps.last, f.call)).values.map(_.minBy(f => (f.steps.size, f.steps.map(s => (s.file, s.line)).mkString))).toList
      .sortBy(f => (f.steps.last.file, f.steps.last.line, f.steps.last.column))
    Outcome(findings, commonFine && fine && found.forall(_._1.complete) && Dropped.searches.get == cut)
  }

  private def finding(rule: Rule, path: Vector[PathElement], callOf: Map[Long, Call]): Option[Finding] = {
    val sink = path.last.node
    val end = callOf.get(sink.id)
    // Joern marks steps through its own tables as invisible; the first and last always count.
    val shown = path.head +: path.drop(1).dropRight(1).filter(_.visible) :+ PathElement(end.getOrElse(sink))
    val steps = shown.flatMap(e => step(e.node)).toList
    val short = steps.zipAll(steps.drop(1), null, null).collect { case (a, b) if b == null || (a.file, a.line) != (b.file, b.line) => a }
    Option.when(step(end.getOrElse(sink)).isDefined && short.nonEmpty)(Finding(rule, short, end.map(_.name).getOrElse("")))
  }

  private val shift = Frontends.shift(spec.language)
  private def step(n: AstNode): Option[Step] = n match {
    case c: CfgNode =>
      for (f <- c.file.name.nextOption() if f != "<unknown>" && f != "<empty>"; l <- c.lineNumber if l > 0)
        yield Step(f, l, c.columnNumber.map(_ + shift).filter(_ > 0).getOrElse(0))
    case _ => None
  }
}

object Engine {
  def isArg(e: Expression, a: Arg): Boolean = a match {
    case i: Int => e.argumentIndex == i && e.argumentName.isEmpty
    case k: String => e.argumentName.contains(k)
  }
}

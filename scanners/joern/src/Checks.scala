package warden.flow

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, Operators}
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** Where a check makes a variable harmless: `if (!ALLOWED.contains(p)) return; run(p)`.
  *
  * A guard is a call that checks some variables. They are clean at every node of the same method whose execution
  * depends on the guard's outcome (Joern's control dependence graph), also when the outcome went through a local
  * variable; after a guard that stands alone or whose bad outcome ends in a function that doesn't return, they are
  * clean at every node that comes after it on every way (the dominator tree). Variables from which the checked one
  * was computed are clean, too (`full = join(base, p); if (!full.startsWith(base)) …`), unless they are assigned
  * anew. Methods of the upload that check a parameter and throw, or return the outcome, are guards themselves.
  *
  * Which outcome is the good one isn't checked: `if (bad(p)) run(p)` counts as checked. The rules choose guards for
  * which nobody writes that.
  */
class Checks(cpg: Cpg, language: String, exits: Option[Pat]) {
  private type Key = String

  private def assignments(m: Method): List[(Expression, Expression)] =
    m.call.nameExact(Operators.assignment).toList.flatMap(c =>
      for (a <- c.argument.find(_.argumentIndex == 1); b <- c.argument.find(_.argumentIndex == 2)) yield (a, b))
  private val assigned = mutable.HashMap[Long, List[(Expression, Expression)]]()
  private def assignmentsOf(m: Method) = assigned.getOrElseUpdate(m.id, assignments(m))

  /** What a use of a variable is called: a name, or a chain of field accesses on one. */
  private def key(n: AstNode): Option[Key] = n match {
    case i: Identifier => Some(i.name)
    case p: MethodParameterIn => Some(p.name)
    case p: MethodParameterOut => Some(p.name)
    case c: Call if c.name == Operators.fieldAccess && c.code.length < 200 && c.code.matches("[\\w.]+") => Some(c.code)
    case _ => None
  }

  private def keys(n: AstNode): Set[Key] = n.ast.flatMap(key).toSet - "this" - "self"

  private def after(starts: Iterator[CfgNode], next: CfgNode => Iterator[CfgNode]): mutable.LinkedHashSet[Long] = {
    val seen = mutable.LinkedHashSet[Long]()
    var todo = starts.toList
    while (todo.nonEmpty) {
      val n = todo.head
      todo = todo.tail
      for (x <- next(n) if seen.add(x.id)) todo = x :: todo
    }
    seen
  }
  private def controlled(n: CfgNode) = n._cdgOut.collect { case x: CfgNode => x }
  private def dominated(n: CfgNode) = n._dominateOut.collect { case x: CfgNode => x }

  /** What the guard checks (receiver and arguments, or `args`), and what it is about. */
  private case class Guarded(vars: Set[Key], nodes: collection.Set[Long], outcome: Boolean, stops: Boolean, replaced: Set[Key], after: collection.Set[Long])

  private def guarded(m: Method, guard: Call, args: List[Arg], after: Option[Pat]): Option[Guarded] = {
    val operands = guard.argument.toList.filter(a => args.isEmpty || args.exists(Engine.isArg(a, _)))
    val as = assignmentsOf(m)
    // The outcome: the guard itself, or a variable that holds it.
    val holders = as.collect { case (l, r) if r.ast.exists(_.id == guard.id) => key(l) }.flatten.toSet
    def about(c: AstNode) = c.ast.exists(x => x.id == guard.id || holders.nonEmpty && x.isInstanceOf[Identifier] && key(x).exists(holders))
    val conditions = m.controlStructure.condition.collect { case c: CfgNode => c }.toList.filter(about)
    val inside = conditions.flatMap(_.ast.collect { case c: CfgNode => c }) ++ (if (holders.isEmpty) guard.inAst.collect { case c: CfgNode => c }.toList else Nil)
    val nodes = this.after((guard :: inside).distinctBy(_.id).iterator, controlled)
    val alone = guard.astParent.isInstanceOf[Block]
    val ends = nodes.nonEmpty && exits.isDefined && m.call.exists(c => nodes(c.id) && exits.exists(_.matches(c.name)))
    val stops = ends || alone || nodes.nonEmpty && (
      m.controlStructure.exists(c => c.controlStructureType == "THROW" && c.ast.exists(x => nodes(x.id))) ||
        m.call.exists(c => (c.name == "<operator>.throw" || c.name == "<operator>.raise") && nodes(c.id)))
    if (ends || alone) nodes ++= this.after(Iterator(guard) ++ conditions.iterator, dominated)
    // Backwards: what the checked variables were computed from, before the check.
    val earlier = as.filterNot((l, _) => nodes(l.id))
    var vars = operands.flatMap(keys).toSet
    val from = mutable.ListBuffer[String]()
    operands.foreach(o => from ++= o.ast.collect { case e: Expression => e.code })
    var grown = true
    while (grown) {
      val more = earlier.filter((l, _) => key(l).exists(vars)).flatMap { (_, r) => from ++= r.ast.collect { case e: Expression => e.code }; keys(r) }
      grown = more.exists(!vars(_))
      vars ++= more
      if (from.size > 10_000) grown = false
    }
    if (vars.isEmpty || !after.forall(p => from.distinct.exists(p.matches))) return None
    // `if (!ok(p)) p = "/";`: whatever p was, what comes after the check is fine. The new value must be a constant or
    // come from outside the method (`settings.HOME`, `reverse("home")`): from a variable of the method it could be
    // the next unchecked one.
    val local = m.parameter.name.toSet ++ as.flatMap((l, _) => key(l))
    val replaced = as.collect { case (l, r) if nodes(l.id) && keys(r).forall(k => !local(k) && !local(k.takeWhile(_ != '.'))) => key(l) }.flatten.toSet & operands.flatMap(keys).toSet
    val later = if (replaced.isEmpty) Set.empty[Long] else this.after(Iterator(guard) ++ conditions.iterator, dominated)
    // Assigned anew from something else after the check: that value wasn't checked.
    val again = as.collect { case (l, r) if nodes(l.id) && key(l).exists(vars) && !keys(r).subsetOf(vars) => key(l).get }.toSet
    vars --= again
    val outcome = holders.nonEmpty && m.ast.isReturn.exists(about) || m.ast.isReturn.exists(r => about(r) || nodes(r.id))
    Option.when(vars.nonEmpty || replaced.nonEmpty)(Guarded(vars, nodes, outcome, stops, replaced, later))
  }

  /** The nodes that `guards` make clean. A guard is a call, the arguments it checks and what must come before. */
  def clean(guards: List[(Call, List[Arg], Option[Pat])]): Set[Long] = {
    val result = mutable.HashSet[Long]()
    val done = mutable.HashSet[Long]()
    var todo = guards
    // A guard in a helper makes the helper's calls guards: at most three levels.
    for (_ <- 1 to 3) {
      val next = mutable.ListBuffer[(Call, List[Arg], Option[Pat])]()
      for ((call, args, after) <- todo if done.add(call.id); m = call.method; g <- guarded(m, call, args, after)) {
        def add(n: StoredNode & AstNode, vars: Set[Key]) = if (key(n).exists(vars)) result += n.id
        m.ast.foreach {
          case n: CfgNode if g.nodes(n.id) => add(n, g.vars)
          case n: CfgNode if g.after(n.id) => add(n, g.replaced)
          case _ =>
        }
        if (g.stops) m.parameter.asOutput.foreach(add(_, g.vars))
        val checked = m.parameter.filter(p => g.vars(p.name)).index.toList
        if (checked.nonEmpty && (g.outcome || g.stops))
          next ++= m._callIn.collect { case c: Call => (c, checked.map(i => i: Arg), None) }
      }
      todo = next.toList
    }
    result.toSet
  }

  /** The operands of a composed text for which `safe` matches the text before them, other operands written as {}:
    * `"https://api.example/x?q=" + p`, `f"{settings.API}/users/{p}"`.
    */
  def behindPrefix(safe: Pat): Set[Long] = {
    def leaves(e: Expression): List[Expression] = e match {
      case c: Call if c.name == Operators.addition => c.argument.toList.sortBy(_.argumentIndex).flatMap(leaves)
      case x => List(x)
    }
    def ordered(c: Call) = c.argument.toList.sortBy(_.argumentIndex)
    def before(parts: List[Expression]): List[Long] =
      parts.zip(parts.scanLeft("")((t, e) => if (t.length > 2000) t else t + literal(e).getOrElse("{}")))
        .collect { case (e, t) if t.nonEmpty && literal(e).isEmpty && safe.matches(t) => e.id }
    /** A format string and its operands: the text before the n-th placeholder is what stands before the n-th operand. */
    def formatted(format: Expression, operands: List[Expression], hole: String): List[Long] =
      literal(format).toList.flatMap { f =>
        val pieces = f.split(hole, -1).toList
        operands.zipWithIndex.collect { case (o, i) if i + 1 < pieces.size && safe.matches(pieces.take(i + 1).mkString("{}")) => o.id }
      }
    /** Kotlin: of "/x/$a/${b}" the graph has only a and b, the text is in the code. */
    def template(c: Call, operands: List[Expression]): List[Long] = {
      val text = unquote(c.code)
      val before = new StringBuilder
      var at = 0
      operands.flatMap { o =>
        val found = List("${" + o.code + "}", "$" + o.code).map(t => (text.indexOf(t, at), t.length)).filter(_._1 >= 0).minOption
        found.flatMap { (i, n) =>
          before ++= text.substring(at, i)
          val r = Option.when(before.nonEmpty && safe.matches(before.toString))(o.id)
          before ++= "{}"
          at = i + n
          r
        }
      }
    }
    val percents = "%[-+0-9.# ]*[a-zA-Z]"
    // Only the first of several added strings starts the value, so only the outermost sum counts.
    val sums = cpg.call.nameExact(Operators.addition)
      .filterNot(_.astParent match { case p: Call => p.name == Operators.addition; case _ => false }).flatMap(c => before(leaves(c)))
    val texts = cpg.call.nameExact(Operators.formatString).flatMap(c => if (language == "kotlin") template(c, ordered(c)) else before(ordered(c)))
    val percent = cpg.call.nameExact(Operators.modulo).flatMap(c => ordered(c) match {
      case List(f, t: Call) if t.name.startsWith("<operator>.tuple") => formatted(f, ordered(t), percents)
      case List(f, o) => formatted(f, List(o), percents)
      case _ => Nil
    })
    val formats = cpg.call.name("format|formatted").flatMap(c => ordered(c) match {
      case (f: Literal) :: rest if f.argumentIndex == 0 => formatted(f, rest, if (c.name == "format") "\\{[^{}]*\\}" else percents)
      case l => l.dropWhile(_.argumentIndex == 0) match { case f :: rest => formatted(f, rest, percents); case _ => Nil }
    })
    (sums ++ texts ++ percent ++ formats).toSet
  }

  /** The value of a string constant: a literal, or a name in capitals that one literal is assigned to. */
  private def literal(e: Expression): Option[String] = e match {
    case l: Literal => Some(unquote(l.code))
    case i: Identifier => constants.get(i.name)
    case c: Call if c.name == Operators.fieldAccess => constants.get(c.code.split('.').last)
    case c: Call if c.name.startsWith("<operator>.formattedValue") => c.argument.toList match { case List(l: Literal) => Some(unquote(l.code)); case _ => None }
    case _ => None
  }

  private lazy val constants: Map[String, String] =
    cpg.call.nameExact(Operators.assignment).toList.flatMap { c =>
      val name = c.argument.find(_.argumentIndex == 1).map(_.code.split('.').last).getOrElse("")
      Option.when(name.matches("_*[A-Z][A-Z0-9_]*"))(name -> c.argument.find(_.argumentIndex == 2).collect { case l: Literal => unquote(l.code) })
    }.groupMap(_._1)(_._2).collect { case (n, List(Some(v))) => n -> v }

  private def unquote(s: String): String = {
    val t = s.dropWhile(c => c.isLetter && s.exists(q => q == '"' || q == '\'')) // Python's r"", b""
    val q = List("\"\"\"", "'''", "\"", "'").find(t.startsWith)
    q.fold(s)(x => t.stripPrefix(x).stripSuffix(x))
  }
}

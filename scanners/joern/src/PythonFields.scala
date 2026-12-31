package warden.flow

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, Operators}
import io.shiftleft.semanticcpg.language.*

/** Where the value of `self.x` comes from when the method that uses it doesn't assign it: what the other methods of the
  * class, its base classes and its subclasses in the upload assign to it, or what the property of that name returns.
  * Joern's data dependences end at the method's border, so what a constructor stores was lost.
  *
  * All objects of a class are taken as one.
  */
object PythonFields {
  private val field = "self\\.(\\w+)".r

  def apply(cpg: Cpg): Map[Long, List[CfgNode]] = {
    def owner(m: Method) = m.fullName.take(m.fullName.lastIndexOf('.').max(0))
    val writes = cpg.assignment.toList.flatMap { a =>
      (a.argument.find(_.argumentIndex == 1), a.argument.find(_.argumentIndex == 2)) match {
        case (Some(l), Some(r)) if !r.isInstanceOf[Literal] => l.code match {
            case field(f) => List((owner(a.method), f, a.method, l, r))
            case _ => Nil
          }
        case _ => Nil
      }
    }
    val targets = cpg.assignment.flatMap(_.argument.find(_.argumentIndex == 1)).map(_.id).toSet
    val assignedIn = cpg.assignment.flatMap(a => a.argument.find(_.argumentIndex == 1).map(l => (a.method.id, l.code))).toSet
    val byField = (writes.map((c, f, _, _, r) => ((c, f), r: CfgNode)) ++ properties(cpg, owner)).groupMap(_._1)(_._2)
    val bases = cpg.typeDecl.isExternal(false).map(t => t.fullName -> t.inheritsFromTypeFullName.toList).toMap
    def line(c: String, seen: Set[String]): Set[String] =
      if (seen(c) || seen.size > 20) seen else bases.getOrElse(c, Nil).foldLeft(seen + c)((s, b) => line(b, s))
    val below = bases.toList.flatMap((c, bs) => bs.map(_ -> c)).groupMap(_._1)(_._2)
    def under(c: String, seen: Set[String]): Set[String] =
      if (seen(c) || seen.size > 200) seen else below.getOrElse(c, Nil).foldLeft(seen + c)((s, b) => under(b, s))
    val lines = scala.collection.mutable.HashMap[String, Set[String]]()
    cpg.call.nameExact(Operators.fieldAccess).iterator.flatMap { c =>
      c.code match {
        case field(f) if !targets(c.id) && !assignedIn((c.method.id, c.code)) =>
          val from = lines.getOrElseUpdate(owner(c.method), line(owner(c.method), Set.empty) ++ under(owner(c.method), Set.empty)).toList.sorted.flatMap(o => byField.getOrElse((o, f), Nil))
          Option.when(from.nonEmpty && from.size <= 50)(c.id -> from)
        case _ => None
      }
    }.toMap
  }

  private def properties(cpg: Cpg, owner: Method => String): List[((String, String), CfgNode)] = {
    // Python's decorators are calls around the function: `path = property(def path(...))`.
    val names = cpg.call.name("property|cached_property").flatMap(c => c.inAstMinusLeaf.collectAll[Call].nameExact(Operators.assignment)
      .argument(1).code.map(n => (c.method.fullName, n))).toSet
    cpg.method.isExternal(false).filter(m => names.exists((c, n) => n == m.name && c.stripSuffix(".<body>") == owner(m)))
      .flatMap(m => m.ast.isReturn.astChildren.collect { case e: Expression => ((owner(m), m.name), e: CfgNode) }).toList
  }
}

/** The counter in `for i, x in enumerate(xs)`: Python's frontend turns the pair into tmp[0] and tmp[1], and the first is
  * a number whatever xs holds.
  */
object PythonCounters {
  def apply(cpg: Cpg): Set[Long] = {
    def sides(m: Method) = m.call.nameExact(Operators.assignment).toList.flatMap(a =>
      for (l <- a.argument.find(_.argumentIndex == 1); r <- a.argument.find(_.argumentIndex == 2)) yield (l.code, r.code))
    cpg.call.nameExact("enumerate").method.dedup.flatMap { m =>
      val all = sides(m)
      val iterators = all.collect { case (l, r) if r.matches("(?s)tmp\\d+ = enumerate\\(.*") => l + ".__next__()" }.toSet
      val pairs = all.collect { case (l, r) if iterators(r) => l + "[0]" }.toSet
      m.call.nameExact(Operators.indexAccess).filter(c => pairs(c.code)).id
    }.toSet
  }
}

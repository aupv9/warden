package warden.flow

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, EdgeTypes, PropertyNames}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** Links calls of methods that a class of the upload inherits from another one: `Child(x)` without a constructor of
  * its own, `child.run(x)`, `self.run(x)`, and `super().run(x)`. Joern gives them the name `Child.run`, which nothing
  * has, none, or that of a method with this name in another class of the file.
  */
class PythonInherited(cpg: Cpg) extends CpgPass(cpg) {
  override def run(diff: DiffGraphBuilder): Unit = {
    val classes = cpg.typeDecl.isExternal(false).map(t => t.fullName -> t.inheritsFromTypeFullName.toList).toMap
    val methods = cpg.method.isExternal(false).map(m => m.fullName -> m).toMap
    // A class and its bases, from left to right and depth first: Python's order for all but diamonds. Each class once:
    // the number of ways up can grow with every level.
    val lines = mutable.HashMap[String, List[String]]()
    def line(c: String): List[String] = lines.getOrElseUpdate(c, {
      val seen = mutable.LinkedHashSet[String]()
      var todo = List(c)
      while (todo.nonEmpty && seen.size < 100) {
        val x :: rest = todo: @unchecked
        todo = if (seen.add(x)) classes.getOrElse(x, Nil) ++ rest else rest
      }
      seen.toList
    })
    def first(of: List[String], name: String) = of.iterator.flatMap(c => methods.get(s"$c.$name")).nextOption()
    def find(c: String, name: String): Option[Method] = first(line(c), name)
    def above(c: String, name: String): Option[Method] = first(line(c).drop(1), name)
    def owner(full: String) = full.take(full.lastIndexOf('.').max(0))
    val byName = classes.keys.toList.groupBy(_.split('.').last).collect { case (n, List(c)) => n -> c }
    // `Child(x).run()` is `tmp0 = Child(x); tmp0.run()`, and Joern mixes up the tmp0 of different functions.
    val made = cpg.assignment.toList.flatMap { a =>
      (a.argument.find(_.argumentIndex == 1), a.argument.find(_.argumentIndex == 2)) match {
        case (Some(l: Identifier), Some(r: Call)) if l.name.matches("tmp\\d+") => List((a.method.id, l.name) -> r)
        case _ => Nil
      }
    }.groupMap(_._1)(_._2).collect { case (k, List(r)) if r.code.startsWith(r.name + "(") => k -> r.name }
    def ofReceiver(c: Call): Option[String] = c.argument.find(_.argumentIndex == 0).flatMap {
      case i: Identifier if i.name == "self" || i.name == "cls" => Some(owner(c.method.fullName))
      case i: Identifier if made.contains((c.method.id, i.name)) => byName.get(made((c.method.id, i.name)))
      case i: Identifier => Some(i.typeFullName.stripSuffix("<meta>"))
      case x: Call if x.code.startsWith(x.name + "(") => byName.get(x.name)
      case _ => None
    }.filter(classes.contains)
    for (c <- cpg.call if c.name.nonEmpty && !c.name.startsWith("<")) {
      val now = c._callOut.collectFirst { case m: Method if !m.isExternal => m }
      val target = (
        if (c.code.startsWith("super(")) above(owner(c.method.fullName), c.name)
        else ofReceiver(c).flatMap(find(_, c.name)).orElse(
          if (now.isEmpty && classes.contains(owner(c.methodFullName))) above(owner(c.methodFullName), c.methodFullName.split('.').last) else None)
      ).filterNot(m => now.exists(_.id == m.id))
      for (m <- target) {
        c.outE(EdgeTypes.CALL).foreach(diff.removeEdge)
        diff.setNodeProperty(c, PropertyNames.MethodFullName, m.fullName)
        diff.addEdge(c, m, EdgeTypes.CALL)
      }
    }
  }
}

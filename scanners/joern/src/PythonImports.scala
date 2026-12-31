package warden.flow

import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.PropertyNames
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** Rewrites what Python's import statements name to the file in the upload that defines it, before Joern resolves
  * them. Joern (4.0.708) understands `from a.b import f` and `from .b import f` when a/b.py defines f, but not:
  *   - `from ..b import f` and `from .b import f` in a file at the top (it looks for "//b.py")
  *   - a name that a package's __init__.py only passes on (`from .b import f` there), also with `*`
  *   - a source root that isn't the upload's root (backend/app/db.py imported as app.db)
  * A call it can't resolve ends in an unknown method, so the flow into it is lost without a word.
  */
class PythonImports(cpg: Cpg) extends CpgPass(cpg) {
  private def dotted(file: String) = {
    val p = file.stripPrefix("./").stripSuffix(".py").replace('/', '.')
    if (p == "__init__") "" else p.stripSuffix(".__init__")
  }

  override def run(diff: DiffGraphBuilder): Unit = {
    val files = cpg.file.name.filter(_.endsWith(".py")).toSet
    val modules = files.map(f => dotted(f) -> f).toMap
    val packages = modules.keySet.flatMap(m => m.split('.').inits.map(_.mkString(".")).toSet)
    val defined = mutable.Map.empty[String, mutable.Set[String]] // module -> names defined at its top
    for (m <- cpg.method.nameExact("<module>"); f <- m.file.name.headOption) {
      val names = defined.getOrElseUpdate(dotted(f), mutable.Set.empty)
      m.astChildren.collectAll[Method].foreach(x => names += x.name)
      m.astChildren.collectAll[TypeDecl].foreach(x => names += x.name)
      m.block.astChildren.collectAll[Method].foreach(x => names += x.name)
      m.block.astChildren.collectAll[TypeDecl].foreach(x => names += x.name)
      m.block.astChildren.isCall.nameExact("<operator>.assignment").foreach { a =>
        // `f = def f(...)` and `f = import(...)` are how Joern writes definitions and imports.
        if (!a.argument.argumentIndex(2).isCall.name.exists(_ == "import"))
          a.argument.argumentIndex(1).isIdentifier.name.foreach(names += _)
      }
    }
    def absolute(entity: String, file: String): String = {
      val dots = entity.takeWhile(_ == '.').length
      if (dots == 0) entity
      else {
        val dir = file.split('/').dropRight(1).toList
        (dir.dropRight(dots - 1) ++ entity.drop(dots).split('.').filter(_.nonEmpty)).mkString(".")
      }
    }
    // A source root: the directory from which a.b is found, the nearest one to the importing file.
    def rooted(entity: String, file: String): String = {
      val first = entity.takeWhile(_ != '.')
      if (packages(first)) entity
      else {
        val dir = file.split('/').dropRight(1).toList
        dir.inits.map(_.mkString(".")).filter(_.nonEmpty).map(_ + "." + first).find(packages)
          .orElse(packages.filter(p => p.endsWith("." + first)).toList.sortBy(p => (p.count(_ == '.'), p)).headOption)
          .map(p => p + entity.drop(first.length)).getOrElse(entity)
      }
    }
    val imports = cpg.imports.l.flatMap { i =>
      for (e <- i.importedEntity; f <- i.file.name.headOption) yield (i, rooted(absolute(e, f), f), f)
    }
    val passedOn = mutable.Map.empty[String, mutable.Map[String, String]] // module -> alias -> entity
    val stars = mutable.Map.empty[String, mutable.ListBuffer[String]]
    for ((i, e, f) <- imports) {
      if (e.endsWith(".*")) stars.getOrElseUpdate(dotted(f), mutable.ListBuffer.empty) += e.dropRight(2)
      else i.importedAs.foreach(a => passedOn.getOrElseUpdate(dotted(f), mutable.Map.empty)(a) = e)
    }
    def resolve(entity: String, depth: Int): Option[String] = {
      val parts = entity.split('.').toList
      val n = (parts.length to 1 by -1).find(k => modules.contains(parts.take(k).mkString("."))).getOrElse(0)
      if (n == 0) return None
      val (m, rest) = (parts.take(n).mkString("."), parts.drop(n))
      rest match {
        case Nil => Some(m)
        case x :: more =>
          def go(e: String) = if (depth == 0) None else resolve((e :: more).mkString("."), depth - 1)
          if (defined.get(m).exists(_(x))) Some(entity)
          else passedOn.get(m).flatMap(_.get(x)).filter(_ != entity).flatMap(go)
            .orElse(stars.get(m).flatMap(_.iterator.filter(_ != m).flatMap(s => go(s"$s.$x")).nextOption()))
      }
    }
    for ((i, e, _) <- imports; if !e.endsWith(".*")) {
      val to = resolve(e, 8).getOrElse(e)
      if (!i.importedEntity.contains(to)) diff.setNodeProperty(i, PropertyNames.ImportedEntity, to)
    }
  }
}

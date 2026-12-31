package warden.flow

import io.shiftleft.codepropertygraph.generated.{Cpg, PropertyNames}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

import java.nio.file.{Files, Path}

/** Gives a parameter the class that its annotation names. Joern keeps "typing.Annotated" of `Annotated[Repo, Depends(f)]`,
  * nothing of `Repo | None`, and the bare name of a class in the same file, so a call on a parameter that FastAPI
  * fills (`repo.find(x)`) isn't linked to Repo.find. Runs after PythonImports, before the type recovery.
  */
class PythonParamTypes(cpg: Cpg, text: MethodParameterIn => String) extends CpgPass(cpg) {
  private val wrapped = """(?s)(?:typing\.|t\.)?(?:Annotated|Optional|Type|type|ClassVar|Final)\[\s*(.*)""".r
  private def name(annotation: String): Option[String] = annotation.trim.stripPrefix("\"").stripPrefix("'") match {
    case wrapped(in) => name(in)
    case a => """^([A-Za-z_][\w.]*)\s*(?:$|[,\]"']|\|\s*None)""".r.findFirstMatchIn(a).map(_.group(1))
      .orElse("""^None\s*\|\s*([A-Za-z_][\w.]*)""".r.findFirstMatchIn(a).map(_.group(1)))
  }

  override def run(diff: DiffGraphBuilder): Unit = {
    val classes = cpg.typeDecl.isExternal(false).fullName.toSet
    def ofEntity(e: String): Option[String] = {
      val parts = e.split('.')
      (parts.length - 1 to 1 by -1).iterator.flatMap { n =>
        val (m, c) = (parts.take(n).mkString("/"), parts.drop(n).mkString("."))
        List(s"$m.py:<module>.$c", s"$m/__init__.py:<module>.$c")
      }.find(classes)
    }
    val imported = cpg.imports.l.flatMap(i => for (f <- i.file.name.headOption; a <- i.importedAs; e <- i.importedEntity) yield (f, a) -> e).toMap
    for (p <- cpg.parameter if !p.method.isExternal; f <- p.file.name.headOption) {
      val t = text(p)
      val colon = t.indexOf(':'); val eq = t.indexOf('=')
      if (colon > 0 && (eq < 0 || colon < eq)) name(t.drop(colon + 1)).foreach { n =>
        val head = n.takeWhile(_ != '.')
        val full = Option(s"$f:<module>.$n").filter(classes).orElse(imported.get((f, head)).flatMap(e => ofEntity(e + n.drop(head.length))))
        full.filter(_ != p.typeFullName).foreach(x => diff.setNodeProperty(p, PropertyNames.TypeFullName, x))
      }
    }
  }
}

package warden.flow

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, EdgeTypes, PropertyNames}
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*

/** Links a call on a value of unknown type (`order.to_invoice()`) to the only method of that name in the upload.
  *
  * Instead of Joern's NaiveCallLinker, which does so for every name: in a Django project with one class-based view,
  * every `request.GET.get("q")` became a call of that view's `get`, and the request data ended there. So names that
  * Python's own types and the usual libraries have, too, are left alone.
  */
class PythonNames(cpg: Cpg) extends CpgPass(cpg) {
  import PythonNames.*

  override def run(diff: DiffGraphBuilder): Unit = {
    val methods = cpg.method.isExternal(false)
      .filter(m => !m.name.startsWith("<") && !m.fullName.contains("<meta") && !common(m.name) && !m.name.matches("__\\w+__"))
      .toList.groupBy(_.name).collect { case (n, List(m)) => n -> m }
    // The type recovery does the same inside one file, also for the common names: undone, unless the value is `self` or
    // of a class of the upload.
    val classes = cpg.typeDecl.isExternal(false).fullName.toSet - "ANY"
    val ours = cpg.method.isExternal(false).fullName.toSet
    def known(e: Expression) = e match {
      case i: Identifier => i.name == "self" || i.name == "cls" || classes(i.typeFullName) || classes(i.typeFullName.stripSuffix("<meta>"))
      case x: Call => x.name == "super" || classes(x.typeFullName) || classes(x.typeFullName.stripSuffix("<meta>"))
      case _ => true
    }
    for (c <- cpg.call if common(c.name) && c.argument.find(_.argumentIndex == 0).exists(!known(_)) &&
           ours(c.methodFullName)) {
      c.outE(EdgeTypes.CALL).foreach(diff.removeEdge)
      diff.setNodeProperty(c, PropertyNames.MethodFullName, PythonCalls.Unknown)
    }
    for (c <- cpg.call; m <- methods.get(c.name)
         if c.argument.exists(_.argumentIndex == 0) && (c.methodFullName == PythonCalls.Unknown || c._callOut.isEmpty)) {
      c.outE(EdgeTypes.CALL).foreach(diff.removeEdge)
      diff.setNodeProperty(c, PropertyNames.MethodFullName, m.fullName)
      diff.addEdge(c, m, EdgeTypes.CALL)
    }
  }
}

object PythonNames {
  private val common: Set[String] = """
    get post put patch delete head options request fetch read readline readlines write writelines open close flush seek
    append extend insert remove pop clear copy count index sort reverse add discard update union items keys values
    setdefault join split rsplit splitlines strip lstrip rstrip replace format encode decode lower upper title find
    startswith endswith search match sub group groups all any first last one filter exclude order_by create save
    execute executemany commit rollback cursor connect run start stop send recv submit apply map result
    info debug warning error exception critical log load loads dump dumps parse render exists resolve
    json text data set type name path url id user next iter hash sum min max len validate is_valid serialize
  """.trim.split("\\s+").toSet
}

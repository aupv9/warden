package warden.flow

import scala.util.matching.Regex

// The rules (rules/flow/<language>.json; README there): what is request data, which calls
// are dangerous and what makes a value harmless. They are Warden's own files, built into the
// image, never the upload's. An unknown key is an error, so that a typo can't switch a rule off.

/** One way to name nodes of the code property graph. Every given regex must match the whole text. */
case class Matcher(
    kind: String, // "call" | "param" | "field"
    name: Option[Regex], // the called method's, parameter's or member's name
    method: Option[Regex], // call: the callee's full name; param: the full name of its method
    code: Option[Regex], // the source text of the node
    annotation: Option[Regex], // param: a name of its annotations
    methodAnnotation: Option[Regex], // param: a name of its method's annotations or decorators
    typeName: Option[Regex], // param: its type's full name; call: the receiver's
    notType: Option[Regex],
    args: List[Int] // sinks: the arguments that must not hold request data (0 = receiver, empty = all from 1)
)

case class Rule(
    id: String,
    message: String,
    level: String, // SARIF: error | warning | note
    securitySeverity: String,
    confidence: String,
    cwe: List[String],
    owasp: List[String],
    references: List[String],
    sources: List[Matcher], // more sources, only for this rule
    sinks: List[Matcher],
    sanitizers: List[Matcher] // a flow through one of these is dropped
)

case class Spec(language: String, sources: List[Matcher], sanitizers: List[Matcher], rules: List[Rule])

object Spec {
  private val matcherKeys = Set("note", "kind", "name", "method", "code", "annotation", "method_annotation", "type", "not_type", "args")
  private val ruleKeys = Set("note", "id", "message", "level", "security_severity", "confidence", "cwe", "owasp", "references", "sources", "sinks", "sanitizers")
  private val specKeys = Set("note", "language", "sources", "sanitizers", "rules")

  private def obj(v: ujson.Value, allowed: Set[String], where: String) = {
    val o = v.obj
    val extra = o.keySet.filterNot(allowed)
    if (extra.nonEmpty) throw new IllegalArgumentException(s"$where: unknown key ${extra.mkString(", ")}")
    o
  }

  private def matcher(v: ujson.Value, where: String): Matcher = {
    val o = obj(v, matcherKeys, where)
    def re(k: String) = o.get(k).map(x => x.str.r)
    val kind = o("kind").str
    if (!Set("call", "param", "field")(kind)) throw new IllegalArgumentException(s"$where: kind $kind")
    Matcher(kind, re("name"), re("method"), re("code"), re("annotation"), re("method_annotation"), re("type"), re("not_type"),
      o.get("args").map(_.arr.map(_.num.toInt).toList).getOrElse(Nil))
  }

  private def matchers(o: collection.Map[String, ujson.Value], key: String, where: String) =
    o.get(key).map(_.arr.zipWithIndex.map((v, i) => matcher(v, s"$where.$key[$i]")).toList).getOrElse(Nil)

  def parse(text: String): Spec = {
    val o = obj(ujson.read(text), specKeys, "spec")
    val rules = o("rules").arr.map { v =>
      val r = obj(v, ruleKeys, "rule")
      val id = r("id").str
      def strings(k: String) = r.get(k).map(_.arr.map(_.str).toList).getOrElse(Nil)
      Rule(id, r("message").str, r("level").str, r("security_severity").str, r("confidence").str, strings("cwe"), strings("owasp"),
        strings("references"), matchers(r, "sources", id), matchers(r, "sinks", id), matchers(r, "sanitizers", id))
    }.toList
    Spec(o("language").str, matchers(o, "sources", "spec"), matchers(o, "sanitizers", "spec"), rules)
  }
}

package warden.flow

import java.util.regex.PatternSyntaxException

// The rules (rules/flow/<language>.json; README there): what is request data, which calls are dangerous and what
// makes a value harmless. They are Warden's own files, built into the image, never the upload's. Everything that
// isn't exactly as described here is an error, so that a typo can't switch a rule off.

/** `yes` must match and `no` must not; either may be absent. */
case class Cond(yes: Option[Pat], no: Option[Pat]) {
  val isEmpty: Boolean = yes.isEmpty && no.isEmpty
  def apply(text: => String): Boolean = isEmpty || { val t = text; yes.forall(_.matches(t)) && !no.exists(_.matches(t)) }

  /** For lists of names (annotations, base classes): one of them matches `yes`, none matches `no`. */
  def any(texts: => List[String]): Boolean =
    isEmpty || { val t = texts; yes.forall(p => t.exists(p.matches)) && !no.exists(p => t.exists(p.matches)) }
}

/** An argument: its position (0 = the receiver) or its keyword. */
type Arg = Int | String

/** One way to name nodes of the code property graph. */
case class Matcher(
    kind: String, // call | param | field (an access to one) | return (the value a method returns)
    name: Cond, // the called method's, parameter's or field's name; return: the method's
    method: Cond, // call: the callee's full name; param, return: the full name of its method
    code: Cond, // the source text of the node
    typeName: Cond, // param: its type's full name; call, field: the receiver's; return: the method's
    annotation: Cond, // param: the names of its annotations
    methodAnnotation: (Option[String], Option[String]), // param, return: those of its method (Python: the source
    // text of a decorator); {name} stands for the parameter's name, so it is compiled per name
    classAnnotation: Cond, // param, return: those of the enclosing class
    base: Cond, // the enclosing class's bases, their bases in the upload included
    beside: Option[Pat], // param: the name of another parameter of the same method
    args: List[Arg], // sinks: the arguments that must not hold request data; guards: the ones they check (none = all)
    argCode: Cond, // sinks: the source text of such an argument
    where: List[(Arg, Pat)], // calls: other arguments' source text
    notWhere: List[(Arg, Pat)],
    without: Option[Pat], // sinks: not one if a call with this source text is in the same class (Python: module)
    guards: List[Matcher], // sinks: checks that count for this sink only
    after: Option[Pat] // guards: an expression that what is checked was computed from, in the same method
)

/** What an unknown method does with its arguments: pairs from -> to, 0 = receiver, -1 = result. Every argument keeps
  * what it holds; that needn't be said.
  */
case class Flow(method: Option[Pat], name: Option[Pat], flows: List[(Int, Int)])

object Flow {
  /** `*`: every argument, the receiver and keywords included. */
  val Any = -2
}

case class Rule(
    id: String,
    message: String,
    level: String, // SARIF: error | warning | note
    securitySeverity: String,
    confidence: String, // HIGH | MEDIUM | LOW
    cwe: List[String],
    owasp: List[String],
    references: List[String],
    sources: List[Matcher],
    sharedSources: Boolean, // the language's sources count, too
    sinks: List[Matcher],
    sanitizers: List[Matcher],
    guards: List[Matcher],
    flows: List[Flow], // these are tried before the language's
    safePrefix: Option[Pat] // the text before an operand (others written as {}) that makes the operand harmless
)

case class Spec(
    language: String,
    sources: List[Matcher],
    sanitizers: List[Matcher], // calls whose result is harmless
    guards: List[Matcher], // checks: a variable is harmless where the code depends on the outcome of one
    flows: List[Flow],
    safeTypes: Option[Pat], // values of these types can't carry an attack
    exits: Option[Pat], // names of functions that don't return
    rules: List[Rule]
)

object Spec {
  class Invalid(message: String) extends RuntimeException(message)
  private def fail(where: String, what: String) = throw new Invalid(s"$where: $what")

  private val positive = List("name", "method", "code", "type", "annotation", "method_annotation", "class_annotation", "base", "beside")
  private val common = Set("note", "kind", "name", "not_name", "code", "not_code", "type", "not_type", "method", "not_method")
  private val ofCall = Set("args", "where", "not_where", "base", "not_base")
  private val ofMethod = Set("method_annotation", "not_method_annotation", "class_annotation", "not_class_annotation", "base", "not_base")
  private val keysOf = Map(
    "call" -> (common ++ ofCall),
    "param" -> (common ++ ofMethod + "annotation" + "not_annotation" + "beside"),
    "field" -> (common - "method" - "not_method" + "base" + "not_base"),
    "return" -> (common ++ ofMethod)
  )
  private val kindsOf = Map(
    "sources" -> Set("call", "param", "field"),
    "sinks" -> Set("call", "return"),
    "sanitizers" -> Set("call"),
    "guards" -> Set("call")
  )
  private val more = Map("sinks" -> Set("arg_code", "not_arg_code", "without", "guards"), "guards" -> Set("after"))
  private val ruleKeys = Set("note", "id", "message", "level", "security_severity", "confidence", "cwe", "owasp", "references",
    "sources", "shared_sources", "sinks", "sanitizers", "guards", "flows", "safe_prefix")
  private val specKeys = Set("note", "language", "sources", "sanitizers", "guards", "flows", "safe_types", "exits", "rules")

  private type Fields = collection.Map[String, ujson.Value]

  private def obj(v: ujson.Value, allowed: Set[String], where: String): Fields = v match {
    case o: ujson.Obj =>
      val extra = o.value.keySet.filterNot(allowed)
      if (extra.nonEmpty) fail(where, s"unknown key ${extra.mkString(", ")}")
      o.value
    case _ => fail(where, "not an object")
  }
  private def str(v: ujson.Value, where: String): String = v match {
    case ujson.Str(s) if s.trim.nonEmpty => s
    case _ => fail(where, "not a text, or empty")
  }
  private def list(v: ujson.Value, where: String): List[ujson.Value] = v match {
    case ujson.Arr(a) => a.toList
    case _ => fail(where, "not a list")
  }
  private def need(o: Fields, key: String, where: String) = o.getOrElse(key, fail(where, s"$key is missing"))

  private def pat(s: String, where: String): Pat =
    try new Pat(s)
    catch { case e: PatternSyntaxException => fail(where, s"bad regular expression: ${e.getDescription}") }

  private def arg(v: ujson.Value, where: String): Arg = v match {
    case ujson.Num(n) if n.isWhole && n >= 0 && n < 256 => n.toInt
    case ujson.Str(s) if s.matches("[A-Za-z_]\\w*") => s
    case _ => fail(where, "an argument is a position from 0 or a keyword")
  }

  private def matcher(v: ujson.Value, role: String, where: String): Matcher = {
    val kind = v match {
      case o: ujson.Obj => str(need(o.value, "kind", where), s"$where.kind")
      case _ => fail(where, "not an object")
    }
    val keys = keysOf.getOrElse(kind, fail(where, s"no such kind: $kind"))
    if (!kindsOf(role)(kind)) fail(where, s"kind $kind can't be one of $role")
    val o = obj(v, if (kind == "call") keys ++ more.getOrElse(role, Set.empty) else if (role == "sinks") keys ++ Set("without", "guards") else keys, where)
    def text(k: String) = o.get(k).map(str(_, s"$where.$k"))
    def one(k: String) = text(k).map(pat(_, s"$where.$k"))
    def cond(k: String) = Cond(one(k), one("not_" + k))
    def others(k: String) = o.get(k).toList.flatMap {
      case w: ujson.Obj if w.value.nonEmpty =>
        w.value.toList.map((a, p) => arg(a.toIntOption.map(i => ujson.Num(i)).getOrElse(ujson.Str(a)), s"$where.$k") ->
          pat(str(p, s"$where.$k"), s"$where.$k"))
      case _ => fail(s"$where.$k", "not an object, or empty")
    }
    for (k <- List("method_annotation", "not_method_annotation"); s <- text(k)) pat(s.replace("{name}", "x"), s"$where.$k")
    val m = Matcher(kind, cond("name"), cond("method"), cond("code"), cond("type"), cond("annotation"),
      (text("method_annotation"), text("not_method_annotation")), cond("class_annotation"), cond("base"), one("beside"),
      o.get("args").toList.flatMap(list(_, s"$where.args")).map(arg(_, s"$where.args")), cond("arg_code"),
      others("where"), others("not_where"), one("without"), matchers(o, "guards", where), one("after"))
    if (o.contains("args") && m.args.isEmpty) fail(where, "args is empty")
    // Only "not" conditions would match nearly every node.
    if (!positive.exists(o.contains)) fail(where, s"doesn't say what it matches (one of ${positive.mkString(", ")})")
    m
  }

  private def matchers(o: Fields, key: String, where: String): List[Matcher] =
    o.get(key).toList.flatMap(list(_, s"$where.$key")).zipWithIndex.map((v, i) => matcher(v, key, s"$where.$key[$i]"))

  private val arrow = "(\\*|\\d{1,3})->(\\*|-1|\\d{1,3})".r
  private def flows(o: Fields, where: String): List[Flow] =
    o.get("flows").toList.flatMap(list(_, s"$where.flows")).zipWithIndex.map { (v, i) =>
      val at = s"$where.flows[$i]"
      val f = obj(v, Set("note", "method", "name", "flows"), at)
      def re(k: String) = f.get(k).map(x => pat(str(x, s"$at.$k"), s"$at.$k"))
      val r = Flow(re("method"), re("name"), list(need(f, "flows", at), at).map(x => str(x, at) match {
        case arrow(a, "*") if a != "*" => fail(at, "only * can go to *")
        case arrow(a, b) => (if (a == "*") Flow.Any else a.toInt, if (b == "*") Flow.Any else b.toInt)
        case _ => fail(at, "a flow is written 1->2, 0->1, 1->-1 or *->-1")
      }))
      if (r.method.isEmpty && r.name.isEmpty) fail(at, "needs method or name")
      r
    }

  private def rule(v: ujson.Value, i: Int): Rule = {
    val r = obj(v, ruleKeys, s"rules[$i]")
    val id = str(need(r, "id", s"rules[$i]"), s"rules[$i].id")
    if (!id.matches("[a-z0-9]+(-[a-z0-9]+)*")) fail(s"rules[$i]", "id must look like sql-injection")
    def one(k: String) = str(need(r, k, id), s"$id.$k")
    def strings(k: String) = r.get(k).toList.flatMap(list(_, s"$id.$k")).map(str(_, s"$id.$k"))
    def in(k: String, ok: String*) = { val x = one(k); if (!ok.contains(x)) fail(s"$id.$k", s"must be one of ${ok.mkString(", ")}"); x }
    val severity = one("security_severity")
    if (!severity.matches("(10\\.0|[0-9]\\.[0-9])")) fail(s"$id.security_severity", "must be 0.0 to 10.0")
    val cwe = strings("cwe")
    if (cwe.isEmpty || !cwe.forall(_.matches("CWE-\\d+: .+"))) fail(s"$id.cwe", "needs at least one \"CWE-<number>: <name>\"")
    val references = strings("references")
    if (!references.forall(_.startsWith("https://"))) fail(s"$id.references", "must be https URLs")
    val sinks = matchers(r, "sinks", id)
    if (sinks.isEmpty) fail(id, "has no sinks")
    val shared = r.get("shared_sources").forall { case ujson.Bool(b) => b; case _ => fail(s"$id.shared_sources", "must be true or false") }
    Rule(id, one("message"), in("level", "error", "warning", "note"), severity, in("confidence", "HIGH", "MEDIUM", "LOW"), cwe,
      strings("owasp"), references, matchers(r, "sources", id), shared, sinks, matchers(r, "sanitizers", id), matchers(r, "guards", id),
      flows(r, id), r.get("safe_prefix").map(x => pat(str(x, s"$id.safe_prefix"), s"$id.safe_prefix")))
  }

  /** Reads the rules of `language`; throws [[Invalid]] with the place and the reason. */
  def parse(text: String, language: String): Spec = {
    val v = try ujson.read(text) catch { case e: Exception => fail(language, s"not JSON: ${Option(e.getCause).getOrElse(e).getMessage}") }
    // Of two equal keys the parser keeps the last, without a word.
    def keys(v: ujson.Value): Int = v match {
      case o: ujson.Obj => o.value.size + o.value.values.map(keys).sum
      case a: ujson.Arr => a.value.map(keys).sum
      case _ => 0
    }
    if ("\"(?:[^\"\\\\]|\\\\.)*+\"(\\s*:)?".r.findAllMatchIn(text).count(_.group(1) != null) != keys(v)) fail(language, "a key is there twice in the same object")
    val o = obj(v, specKeys, language)
    if (str(need(o, "language", language), "language") != language) fail(language, "is a file for another language")
    val rules = list(need(o, "rules", language), "rules").zipWithIndex.map(rule)
    if (rules.isEmpty) fail(language, "has no rules")
    for ((id, same) <- rules.groupBy(_.id) if same.size > 1) fail(id, "is there twice")
    val sources = matchers(o, "sources", language)
    for (r <- rules if (sources.isEmpty || !r.sharedSources) && r.sources.isEmpty) fail(r.id, "has no sources")
    def re(k: String) = o.get(k).map(x => pat(str(x, k), k))
    Spec(language, sources, matchers(o, "sanitizers", language), matchers(o, "guards", language), flows(o, language),
      re("safe_types"), re("exits"), rules)
  }
}

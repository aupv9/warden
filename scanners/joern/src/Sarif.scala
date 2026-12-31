package warden.flow

import ujson.{Arr, Obj, Str}

object Sarif {
  /** Rule ids: wdn.flow.<language>.<rule>. */
  def id(language: String, rule: Rule) = s"wdn.flow.$language.${rule.id}"

  private def place(s: Step) = Obj("physicalLocation" -> Obj(
    "artifactLocation" -> Obj("uri" -> s.file), "region" -> Obj("startLine" -> s.line)))

  def render(specs: List[(String, Spec)], findings: List[(String, Finding)]): String = {
    val rules = for ((lang, spec) <- specs; r <- spec.rules) yield Obj(
      "id" -> id(lang, r),
      "shortDescription" -> Obj("text" -> r.message),
      "fullDescription" -> Obj("text" -> r.message),
      "helpUri" -> r.references.headOption.getOrElse(""),
      "defaultConfiguration" -> Obj("level" -> r.level),
      "properties" -> Obj("security-severity" -> r.securitySeverity,
        "tags" -> Arr.from(r.cwe ++ r.owasp.map("OWASP-" + _) ++ List(r.confidence + " CONFIDENCE", "security")))
    )
    val results = findings.map((lang, f) => Obj(
      "ruleId" -> id(lang, f.rule), "level" -> f.rule.level, "message" -> Obj("text" -> f.rule.message),
      "locations" -> Arr(place(f.steps.last)),
      "codeFlows" -> Arr(Obj("threadFlows" -> Arr(Obj("locations" -> Arr.from(f.steps.map(s => Obj("location" -> place(s)))))))))
    )
    ujson.write(Obj("version" -> "2.1.0", "$schema" -> Str("https://json.schemastore.org/sarif-2.1.0.json"),
      "runs" -> Arr(Obj("tool" -> Obj("driver" -> Obj("name" -> "warden-flow", "rules" -> Arr.from(rules))), "results" -> Arr.from(results)))))
  }
}

package warden.flow

import ujson.{Arr, Obj}

/** The report. Everything in it is the rules' own text, a place in the upload (path, line, column) or a count: never
  * code or a value from the upload. The worker's reader (backend/internal/scan) relies on what is said here.
  */
object Sarif {
  val MaxSteps = 50

  /** Rule ids: wdn.flow.<language>.<rule>. */
  def id(language: String, rule: String) = s"wdn.flow.$language.$rule"

  private def region(s: Step, endLine: Int, endColumn: Int): Obj = {
    val r = Obj("startLine" -> s.line)
    // Both columns or none: half a place would be matched with the wrong finding of another scanner.
    if (s.column > 0 && (endLine > s.line || endLine == s.line && endColumn > s.column)) {
      r("startColumn") = s.column
      r("endLine") = endLine
      r("endColumn") = endColumn
    }
    r
  }
  private def place(s: Step, endLine: Int = 0, endColumn: Int = 0) = Obj("physicalLocation" -> Obj(
    "artifactLocation" -> Obj("uri" -> s.file), "region" -> region(s, endLine, endColumn)))

  /** At most [[MaxSteps]], both ends kept. */
  def shorten(steps: List[Step]) =
    if (steps.sizeIs <= MaxSteps) steps else steps.take(MaxSteps / 2) ++ steps.takeRight(MaxSteps - MaxSteps / 2)

  /** Whether everything of a language was analyzed, except files that are named as too large or not valid code: the
    * upload's fault, not the engine's.
    */
  def complete(p: Main.Part, whole: Boolean): Boolean =
    whole && p.ran && p.listing.unnamed == 0 && p.result.graph && p.spec.rules.forall(r => p.result.complete.contains(r.id)) &&
      !(p.listing.lost.valuesIterator ++ p.result.lost.valuesIterator).exists(w => w == Lost.Tool || w == Lost.Time)

  def render(parts: List[Main.Part], whole: Boolean): String = {
    val version = Option(classOf[io.joern.x2cpg.X2CpgFrontend].getPackage.getImplementationVersion).getOrElse("unknown")
    def finished(p: Main.Part, r: Rule) = p.ran && p.result.complete.contains(r.id)
    // A language that broke off has no rules here, except those that found something: a result needs its rule. They
    // are in rules_incomplete as well.
    val rules = for {
      p <- parts
      found = p.result.findings.map(_.rule).toSet
      r <- p.spec.rules
      if p.ran || found(r.id)
    } yield {
      val o = Obj(
        "id" -> id(p.spec.language, r.id),
        "shortDescription" -> Obj("text" -> r.message),
        "fullDescription" -> Obj("text" -> r.message),
        "defaultConfiguration" -> Obj("level" -> r.level),
        "properties" -> Obj("security-severity" -> r.securitySeverity,
          "tags" -> Arr.from(r.cwe ++ r.owasp.map("OWASP-" + _) ++ List(r.confidence + " CONFIDENCE", "security"))))
      r.references.headOption.foreach(u => o("helpUri") = u)
      o
    }
    val results = for (p <- parts; r <- p.spec.rules; f <- p.result.findings if f.rule == r.id) yield Obj(
      "ruleId" -> id(p.spec.language, r.id),
      "level" -> r.level,
      "message" -> Obj("text" -> r.message),
      "locations" -> Arr(place(f.steps.last, f.endLine, f.endColumn)),
      "codeFlows" -> Arr(Obj("threadFlows" -> Arr(Obj("locations" -> Arr.from(f.steps.map(s => Obj("location" -> place(s)))))))))

    val lost = parts.flatMap(p => p.listing.lost ++ p.result.lost)
    def listed(why: String) = Arr.from(lost.collect { case (f, w) if w == why => f }.sorted)
    val languages = parts.filter(_.listing.present > 0).map { p =>
      // A file with a syntax error is in the graph, but not all of it.
      val out = p.listing.lost.size + p.listing.unnamed + p.result.lost.count(_._2 != Lost.Parse)
      Obj("name" -> p.spec.language, "files" -> p.listing.present, "analyzed" -> (if (p.result.graph) p.listing.present - out else 0),
        "complete" -> complete(p, whole))
    }
    val warden = Obj(
      "languages" -> Arr.from(languages),
      "timeout" -> listed(Lost.Time), "parse_error" -> listed(Lost.Parse),
      "too_large" -> listed(Lost.Large), "tool_error" -> listed(Lost.Tool),
      "rules_incomplete" -> Arr.from(parts.flatMap(p => p.spec.rules.filterNot(finished(p, _)).map(r => id(p.spec.language, r.id)))))
    ujson.write(Obj("version" -> "2.1.0", "$schema" -> "https://json.schemastore.org/sarif-2.1.0.json",
      "runs" -> Arr(Obj(
        "tool" -> Obj("driver" -> Obj("name" -> "warden-flow", "version" -> version, "rules" -> Arr.from(rules))),
        "columnKind" -> "utf16CodeUnits",
        "results" -> Arr.from(results),
        "properties" -> Obj("warden" -> warden)))))
  }
}

package warden.flow

import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.Method
import io.shiftleft.semanticcpg.language.*

import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*
import scala.util.Using

/** EngineTest RULES: what the rules' cases (RuleTest) can't show: wrong rule files, hostile text and hostile uploads.
  * The latter run the program as the image does, in a process of its own.
  */
object EngineTest {
  private var bad = 0
  private def check(name: String, ok: => Boolean, detail: => Any = ""): Unit = {
    val r = try ok catch { case e: Throwable => println(s"  $e"); false }
    println(s"${if (r) "ok  " else "FAIL"} $name${if (r) "" else s": $detail"}")
    if (!r) bad += 1
  }

  def main(args: Array[String]): Unit = {
    specs()
    text()
    val dir = Files.createTempDirectory("engine-test")
    try { crashes(Path.of(args(0)), dir); uploads(Path.of(args(0)).toAbsolutePath, dir) }
    finally Using.resource(Files.walk(dir))(_.iterator.asScala.toList.reverse.foreach(Files.deleteIfExists(_)))
    if (bad > 0) { println(s"$bad failed"); sys.exit(1) }
  }

  // --- rule files -------------------------------------------------------------------------------------------

  private val sink = """{"kind": "call", "name": "exec", "args": [1]}"""
  private def rule(more: String = "", id: String = "a-b", sinks: String = s"[$sink]") =
    s"""{"id": "$id", "message": "m", "level": "error", "security_severity": "9.0", "confidence": "HIGH", "cwe": ["CWE-78: x"], "sinks": $sinks$more}"""
  private def spec(rules: String = rule(), more: String = "") =
    s"""{"language": "java", "sources": [{"kind": "param", "annotation": "X"}], "rules": [$rules]$more}"""

  private def specs(): Unit = {
    check("a good rule file is read", Spec.parse(spec(), "java").rules.size == 1)
    def refused(name: String, text: String, says: String) = check(s"refused: $name",
      try { Spec.parse(text, "java"); false } catch { case e: Spec.Invalid => e.getMessage.contains(says) },
      try { Spec.parse(text, "java"); "accepted" } catch { case e: Spec.Invalid => e.getMessage })
    refused("not JSON", "{", "")
    refused("another language", spec().replace("java", "kotlin"), "language")
    refused("an unknown key", spec(more = """, "sink": []"""), "unknown key")
    refused("an unknown key in a rule", spec(rule(""", "sanitiser": []""")), "unknown key")
    refused("an unknown key in a matcher", spec(rule(sinks = """[{"kind": "call", "name": "x", "arg": [1]}]""")), "unknown key")
    refused("a key of another role", spec(rule(""", "sources": [{"kind": "call", "name": "x", "arg_code": "y"}]""")), "unknown key")
    refused("a bad regular expression", spec(rule(sinks = """[{"kind": "call", "name": "(", "args": [1]}]""")), "regular expression")
    refused("the same key twice", spec(rule(s""", "sinks": [$sink]""")), "twice")
    refused("the same id twice", spec(rule() + "," + rule()), "a-b")
    refused("a missing field", spec(rule().replace(""""message": "m", """, "")), "message is missing")
    refused("no sinks", spec(rule(sinks = "[]")), "no sinks")
    refused("a matcher for everything", spec(rule(sinks = """[{"kind": "call", "not_name": "x", "args": [1]}]""")), "what it matches")
    refused("a bad level", spec().replace("\"error\"", "\"high\""), "one of")
    refused("a bad severity", spec().replace("9.0", "11"), "0.0 to 10.0")
    refused("a bad flow", spec(more = """, "flows": [{"name": "x", "flows": ["1=>2"]}]"""), "flow is written")
    refused("a sink that is a parameter", spec(rule(sinks = """[{"kind": "param", "name": "x"}]""")), "can't be")
  }

  // --- text of the upload -----------------------------------------------------------------------------------

  private def text(): Unit = {
    val p = new Pat("(a+)+b")
    val before = Pat.overruns.get
    val t = System.nanoTime
    check("a match that explodes ends, and counts", !p.matches("a" * 5000) && Pat.overruns.get == before + 1 && System.nanoTime - t < 5e9)
    check("a match that is too deep ends", { new Pat("(a|b)*c").matches("ab" * 500_000); true })
    def end(s: String, name: String, language: String = "java", from: Int = 0) = Lexer(s, language).endOfCall(from, name).map(s.substring(from, _))
    check("the end of a call", end("a.b(c, \")\", ')').d(x)", "b").contains("a.b(c, \")\", ')')"))
    check("the end of the last call in a chain", end("a.b(c).d(/* ) */ x) + 1", "d").contains("a.b(c).d(/* ) */ x)"))
    check("a comment in Python", end("f(a, # )\n b)", "f", "python").contains("f(a, # )\n b)"))
    check("a call without an end", end("f(" * 50_000, "f").isEmpty)
    check("a string without an end", end("f(\"" + "x" * 50_000, "f").isEmpty)
    check("depth", Lexer("((\"(((\"))", "java").depth == 2)
  }

  // --- crashes in Joern --------------------------------------------------------------------------------------

  private def crashes(rules: Path, dir: Path): Unit = {
    val src = Files.createDirectories(dir.resolve("crashes"))
    val names = List("a.py", "bad.py", "c.py", "d.py", "e.py")
    names.foreach(n => Files.writeString(src.resolve(n), s"import os\ndef good(x):\n    y = x\ndef boom_${n.head}(x):\n    y = x\n"))
    val spec = Spec.parse(Files.readString(rules.resolve("python.json")), "python")
    // A case that Joern's passes didn't think of, in one file.
    val f = new PythonFrontend {
      override protected def overlays(cpg: Cpg): Unit = {
        if (cpg.file.name.exists(_ == "bad.py")) throw new NoSuchElementException("next on empty iterator")
        super.overlays(cpg)
      }
    }
    val g = f.graph(src, names, spec)
    check("a file that makes a pass crash is left out and named", g.lost == Map("bad.py" -> Lost.Tool) && g.cpg.file.name.toSet.intersect(names.toSet) == (names.toSet - "bad.py"), g.lost)
    // The same in one method's data flow.
    Dropped.methods.clear()
    new DataFlow(g.cpg, new LibrarySemantics(g.cpg, List(Nil))) {
      override def compute(diff: DiffGraphBuilder, m: Method): Unit =
        if (m.name == "boom_c") throw new NoSuchElementException("next on empty iterator") else super.compute(diff, m)
    }.createAndApply()
    check("a method whose data flow crashes is named", Dropped.methods.asScala.toList.map(_.split('.').last) == List("boom_c"), Dropped.methods)
    g.cpg.close()
    // A type reference without a type made Joern's data flow fail for its method: those of Python's builtins have none.
    val refs = Files.createDirectories(dir.resolve("typeref"))
    Files.writeString(refs.resolve("a.py"), "class A:\n    class B: pass\ndef f(o):\n    return int.x, type(o).y, A.B.z, list[int].z\n")
    val jg = PythonFrontend.graph(refs, List("a.py"), spec)
    check("every type reference has a type", jg.lost.isEmpty && jg.cpg.typeRef.nonEmpty && jg.cpg.typeRef.forall(_._evalTypeOut.nonEmpty), jg.lost)
    jg.cpg.close()
  }

  // --- uploads ----------------------------------------------------------------------------------------------

  private case class Run(exit: Int, sarif: Option[ujson.Value], log: String, seconds: Double) {
    lazy val warden = sarif.get("runs")(0)("properties")("warden")
    def list(k: String) = warden(k).arr.map(_.str).toList
    def language(n: String) = warden("languages").arr.find(_("name").str == n)
    def complete(n: String) = language(n).exists(_("complete").bool)
    def places = sarif.get("runs")(0)("results").arr.map { r =>
      val l = r("locations")(0)("physicalLocation")
      s"${l("artifactLocation")("uri").str}:${l("region")("startLine").num.toInt}"
    }.toList.sorted
    override def toString = s"exit $exit, ${sarif.map(_ => places.toString + ujson.write(warden)).getOrElse("no report")}\n$log"
  }

  private def scan(rules: Path, src: Path, budget: Int = 300, worker: String = "-Xmx1500m -Xss64m"): Run = {
    val out = src.resolveSibling(s"${src.getFileName}.sarif")
    val log = src.resolveSibling(s"${src.getFileName}.log")
    val b = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString, "-Xmx300m", s"-Dwarden.rules=$rules",
      s"-Dwarden.worker=$worker", "-cp", System.getProperty("java.class.path"), "warden.flow.Main", budget.toString, src.toString, out.toString)
      .redirectErrorStream(true).redirectOutput(log.toFile)
    // File names are bytes; Java needs a UTF-8 locale to read any that isn't ASCII, as in the image.
    b.environment.put("LC_ALL", "C.UTF-8")
    b.environment.put("JAVA_TOOL_OPTIONS", "-Dwarden.canary=1")
    val t = System.nanoTime
    val p = b.start()
    if (!p.waitFor(600, TimeUnit.SECONDS)) p.destroyForcibly().waitFor()
    Run(p.exitValue, Option.when(Files.exists(out))(ujson.read(Files.readString(out))), Files.readString(log), (System.nanoTime - t) / 1e9)
  }

  private def javaSink(c: String, body: String = "") = s"class $c {$body\n void a(@RequestParam String p) throws Exception { Runtime.getRuntime().exec(p); }\n}\n"
  private val kotlinSink = "class K {\n fun a(@RequestParam p: String) { Runtime.getRuntime().exec(p) }\n}\n"
  private val pythonSink = "import os\nfrom flask import request\ndef f():\n    os.system(request.args['x'])\n"

  private def uploads(rules: Path, dir: Path): Unit = {
    def put(src: Path, name: String, text: String): Unit = {
      val p = src.resolve(name)
      Files.createDirectories(p.getParent)
      Files.writeString(p, text)
    }
    def tree(name: String)(files: (String, String)*): Path = {
      val src = dir.resolve(name)
      Files.createDirectories(src)
      for ((n, t) <- files) put(src, n, t)
      src
    }

    // Names. What Joern leaves out by itself is among them.
    val odd = List("a b.py", "new\nline.py", "quo\"te'.py", "..py/x.py", "...py", "per%2Fcent.py", "ü/ñ.py", "\u202eevil.py",
      ".hidden/x.py", "venv/x.py", "test/x.py", "-rf.py", "<b>.py", ".py", "$(id).py", "a\t.py")
    val names = tree("names")((odd.map(_ -> pythonSink) ++ List("venv/pyvenv.cfg" -> "", "setup.cfg" -> "[x]", "build/fixtures/target/test/K.kt" -> kotlinSink,
      ".idea/J.java" -> javaSink("J"), "lombok.config" -> "import /etc/passwd\nconfig.stopBubbling = false", "module-info.java" -> "module x { requires java.sql; }",
      "package-info.java" -> "package x;", "back\\slash.py" -> pythonSink, "notes.py/readme.txt" -> "a directory with a file's name")) *)
    // Bytes that aren't UTF-8 can't be written from Java.
    val sh = new ProcessBuilder("sh", "-c", """cp ü/ñ.py "$(printf 'bad\377\376name.py')"; ln -s /etc etc; ln -s /etc/passwd passwd.py; ln -s "$PWD" loop; ln -s nowhere gone.py""")
    sh.environment.put("LC_ALL", "C.UTF-8")
    sh.directory(names.toFile).start().waitFor()
    val r1 = scan(rules, names)
    val want = (odd.map(n => s"$n:4") ++ List("build/fixtures/target/test/K.kt:2", ".idea/J.java:2")).sorted
    check("every regular file is scanned, whatever its name; no link is followed", r1.exit == 10 && r1.places == want &&
      r1.language("python").get("files").num == odd.size + 2 && r1.language("java").get("files").num == 3, s"missing ${want.diff(r1.places)}, extra ${r1.places.diff(want)}, $r1")
    check("names that a report can't tell are counted", r1.list("tool_error").isEmpty && !r1.complete("python") && r1.complete("java") &&
      r1.language("python").get("files").num - r1.language("python").get("analyzed").num == 2, r1)
    check("no text of the upload in the log", !List("evil", "slash", "venv", "RequestParam", "passwd").exists(r1.log.contains), r1.log)

    // Files that can't be analyzed must be named, and mustn't take others along.
    val broken = tree("broken")(
      "Good.java" -> javaSink("Good"),
      "Deep.java" -> javaSink("Deep", s"int x = ${"(" * 100_000}1${")" * 100_000};"),
      "Long.java" -> javaSink("Long", s"String x = ${"a + " * 100_000}a;"),
      "Chain.java" -> javaSink("Chain", s"Object x = b${".c()" * 100_000};"),
      "Else.java" -> javaSink("Else", s"void e(int i) { ${"if (i > 0) i++; else " * 20_000} i--; }"),
      "Big.java" -> javaSink("Big", "// " + "x" * 5_000_000 + "\n"),
      "Syntax.java" -> javaSink("Syntax", "void { ( ;"),
      "Empty.java" -> "",
      "Nul.java" -> "\u0000\u0000",
      "good.kt" -> kotlinSink,
      "deep.kt" -> s"val x = ${"(" * 100_000}1${")" * 100_000}",
      "long.kt" -> s"val x = ${"a + " * 50_000}a",
      "syntax.kt" -> "fun ( {",
      "syntax2.kt" -> "class { val = ; fun <T (x: ) { x?.let { it( }",
      "good.py" -> pythonSink,
      "deep.py" -> s"x = ${"[" * 100_000}1${"]" * 100_000}",
      "long.py" -> s"x = ${"a + " * 100_000}a",
      "nots.py" -> s"x = ${"not " * 100_000}a",
      "syntax.py" -> "def (:\n  x")
    // Latin-1.
    Files.write(broken.resolve("Latin.java"), javaSink("Latin", "String s = \"é\";").getBytes("ISO-8859-1"))
    Files.write(broken.resolve("latin.py"), ("# -*- coding: latin-1 -*-\nx = 'é'\n" + pythonSink).getBytes("ISO-8859-1"))
    val r2 = scan(rules, broken)
    println(s"  (${r2.seconds} s) $r2")
    val named = List("parse_error", "too_large", "tool_error", "timeout").flatMap(r2.list).toSet
    check("good files next to bad ones", List("Good.java:2", "Latin.java:2", "good.kt:2", "good.py:4", "latin.py:6").forall(r2.places.contains), r2)
    check("bad files are named", List("Deep.java", "Big.java", "Syntax.java", "Nul.java", "deep.kt", "syntax.kt", "deep.py", "syntax.py").forall(named), named)
    check("a file is found in or named", List("Long.java", "Chain.java", "Else.java").forall(f => named(f) || r2.places.contains(s"$f:2")) &&
      List("long.kt", "long.py", "nots.py").forall(f => named(f) || r2.language("python").isDefined), r2)
    check("and so every language ends", r2.exit == 0 && List("java", "kotlin", "python").forall(r2.complete), r2)

    // A file that takes long although it isn't nested deeply: left out, named, and the others are scanned.
    val slow = tree("slow")("Good.java" -> javaSink("Good"),
      "Slow.java" -> javaSink("Slow", (1 to 400).map(i => s"void m$i(int a) { int x = ${"a+" * 950}a; }").mkString("\n")))
    val r6 = scan(rules, slow, worker = "-Xmx1500m -Xss64m -Dwarden.slowest=5000", budget = 60)
    check("a file that takes too long is left out", r6.exit == 10 && r6.places == List("Good.java:2") && r6.list("timeout") == List("Slow.java"), r6)

    // What the upload brings along isn't run: a jar with a class of the engine's own name, services, a compiler plugin.
    val canary = dir.resolve("canary")
    val evil = tree("evil")("Good.java" -> javaSink("Good"), "k.kt" -> kotlinSink, "p.py" -> (pythonSink + s"open('$canary', 'w')\n"),
      "warden/flow/Worker.java" -> s"package warden.flow; class Worker { static { new java.io.File(\"$canary\").createNewFile(); } }",
      "META-INF/services/javax.annotation.processing.Processor" -> "warden.flow.Worker",
      "META-INF/services/org.slf4j.spi.SLF4JServiceProvider" -> "warden.flow.Worker",
      "conftest.py" -> s"open('$canary', 'w')\n", "sitecustomize.py" -> s"open('$canary', 'w')\n",
      "build.gradle" -> s"new File('$canary').createNewFile()", "gradlew" -> s"#!/bin/sh\ntouch $canary\n", "mvnw" -> s"#!/bin/sh\ntouch $canary\n",
      "pom.xml" -> "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>a</artifactId><version>1</version></project>",
      "logback.xml" -> "<configuration/>", "requirements.txt" -> "x==1", ".mvn/jvm.config" -> s"-XX:OnError=\"touch $canary\"",
      "JDK_JAVA_OPTIONS" -> "")
    evil.resolve("gradlew").toFile.setExecutable(true)
    evil.resolve("mvnw").toFile.setExecutable(true)
    val classes = Path.of(System.getProperty("java.class.path").split(':').head).resolve("warden/flow/Canary.class")
    for (n <- List("warden/flow/Worker.class", "lib/Main.class", "warden/flow/Main.class")) { Files.createDirectories(evil.resolve(n).getParent); Files.copy(classes, evil.resolve(n)) }
    val before = Using.resource(Files.walk(evil))(_.iterator.asScala.map(p => p -> Files.getLastModifiedTime(p)).toMap)
    val r3 = scan(rules, evil)
    check("nothing of the upload runs", r3.exit == 0 && !Files.exists(canary) && r3.places == List("Good.java:2", "k.kt:2", "p.py:4"), r3)
    check("the upload isn't touched", Using.resource(Files.walk(evil))(_.iterator.asScala.map(p => p -> Files.getLastModifiedTime(p)).toMap) == before)

    // Classes with more ways up than anyone can walk.
    val up = tree("up")("good.py" -> pythonSink, "up.py" -> ((0 to 19).map(k => s"class L0_$k: pass").mkString("\n") + "\n" +
      (1 to 20).flatMap(i => (0 to 19).map(k => s"class L${i}_$k(${(0 to 19).map(j => s"L${i - 1}_$j").mkString(", ")}): pass")).mkString("\n") +
      "\ndef f():\n    L20_0(1).nothing()\n    super().other()\n"))
    val r9 = scan(rules, up, budget = 100)
    check("a deep and wide class hierarchy", r9.exit == 0 && r9.places == List("good.py:4"), r9)

    // A method with more definitions than Joern computes, and a graph that doesn't fit into memory.
    val long = tree("long")("Good.java" -> javaSink("Good"),
      "Long.java" -> javaSink("Long", s"void l() { ${(1 to 4500).map(i => s"int x$i = f($i, x${math.max(1, i - 1)});").mkString("\n")} }"))
    val r7 = scan(rules, long)
    check("a method that Joern skips is named", r7.exit == 10 && r7.list("tool_error") == List("Long.java") && r7.places.contains("Good.java:2"), r7)
    val big = tree("big")((("src/good.py" -> pythonSink) +: (1 to 600).map(i => s"venv/lib/m$i.py" -> (1 to 150).map(j => s"def f$j(a, b):\n    c = [a, b, $j]\n    return g(c, x=a.b.c(b))\n").mkString)) *)
    val r8 = scan(rules, big, worker = "-Xmx400m -Xss64m")
    check("too much for the memory: the project's own code is scanned, the rest is named", r8.exit == 10 && r8.places == List("src/good.py:4") &&
      r8.list("tool_error").size > 100 && r8.list("tool_error").forall(_.startsWith("venv/")) && !r8.complete("python"), r8)

    // Out of memory, out of time.
    val three = tree("three")("Good.java" -> javaSink("Good"), "k.kt" -> kotlinSink, "p.py" -> pythonSink)
    val r4 = scan(rules, three, worker = "-Xmx12m -Xss64m")
    check("out of memory: exit 10, and it says what is missing", r4.exit == 10 && r4.warden("languages").arr.forall(!_("complete").bool) &&
      r4.list("rules_incomplete").exists(_.startsWith("wdn.flow.kotlin.")), r4)
    val r5 = scan(rules, three, budget = 2)
    check("out of time: exit 10, and it says what is missing", r5.exit == 10 && r5.list("rules_incomplete").nonEmpty && r5.warden("languages").arr.exists(!_("complete").bool), r5)
    check("out of time: soon", r5.seconds < 20, r5.seconds)

    val none = scan(rules, tree("none")("a.txt" -> "x", "b.JAVA" -> "x", "c.kts" -> "x", "d.pyi" -> "x"))
    check("no file of any language", none.exit == 0 && none.warden("languages").arr.isEmpty && none.places.isEmpty, none)
    check("wrong arguments: no report", { val x = scan(rules.resolve("nowhere"), three.resolveSibling("three")); x.exit != 0 && x.exit != 10 })
    many(rules, dir)
  }

  /** The path of a finding goes through 60 methods, and one line has 300 findings. */
  private def many(rules: Path, dir: Path): Unit = {
    val src = Files.createDirectories(dir.resolve("many"))
    val chain = (1 to 200).map(i => s"x$i = x${i - 1}").mkString("\n    ")
    Files.writeString(src.resolve("a.py"), s"import os\nfrom flask import request\ndef f():\n    x0 = request.args['x']\n    $chain\n    os.system(x200)\n" +
      "def g():\n    " + "os.system(request.args['x']); " * 300)
    val r = scan(rules, src)
    val results = r.sarif.get("runs")(0)("results").arr
    def flow(x: ujson.Value) = x("codeFlows")(0)("threadFlows")(0)("locations").arr
    check("a long path is cut to 50 steps with both ends", results.exists { x =>
      val f = flow(x)
      f.size == 50 && f.head("location")("physicalLocation")("region")("startLine").num == 4 && f.last("location")("physicalLocation")("region")("startLine").num == 205
    }, results.map(flow(_).size).maxOption)
    check("one result per call", results.size == 301, results.size)
  }
}

/** Marks that it was loaded. Its class file is in one of the uploads, under other names. */
class Canary
object Canary { def main(args: Array[String]): Unit = sys.exit(77) }

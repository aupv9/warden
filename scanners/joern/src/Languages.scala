package warden.flow

import io.joern.x2cpg.ValidationMode
import io.joern.x2cpg.passes.frontend.{MetaDataPass, TypeNodePass}
import io.joern.x2cpg.report.{Category, ScanReport}
import io.shiftleft.codepropertygraph.generated.nodes.Unknown
import io.shiftleft.codepropertygraph.generated.{Cpg, Languages, NodeTypes}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.utils.IOUtils

import java.nio.file.Path

object JavaFrontend extends Frontend {
  import io.joern.javasrc2cpg.Config
  import io.joern.javasrc2cpg.passes.{AstCreationPass, OuterClassRefPass, TypeInferencePass}
  val language = "java"
  val extension = ".java"

  protected def build(root: Path, files: List[String], report: ScanReport): Cpg = {
    // Without Lombok's delombok: it is a process of its own on the upload's code, and when it
    // fails, Joern drops every Java file and still succeeds. An accessor Lombok would generate
    // is an unknown method then, and data flows through those.
    val config = Config().withInputPath(root.toString).withDelombokMode("no-delombok")
    val cpg = Cpg.empty
    new MetaDataPass(cpg, Languages.JAVASRC, config.inputPath).createAndApply()
    val pass = new AstCreationPass(config, cpg, Some(files.map(root.resolve(_).toString)), report) {
      override def runOnPart(d: DiffGraphBuilder, file: String, a: AstCreationPass.Accumulator): Unit =
        guarded(file, report)(super.runOnPart(d, file, a))
    }
    pass.createAndApply()
    pass.clearJavaParserCaches()
    pass.closeTypeSolvers()
    new OuterClassRefPass(cpg).createAndApply()
    TypeNodePass.withRegisteredTypes(pass.usedTypes(), cpg).createAndApply()
    new TypeInferencePass(cpg).createAndApply()
    cpg
  }

  protected def survives(root: Path, file: String): Boolean = {
    import com.github.javaparser.{JavaParser, ParserConfiguration}
    val c = new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_25)
    new JavaParser(c).parse(root.resolve(file)).getResult.isPresent
  }
}

object KotlinFrontend extends Frontend {
  import io.joern.kotlin2cpg.compiler.{CompilerAPI, ErrorLoggingMessageCollector}
  import io.joern.kotlin2cpg.passes.{AstCreationPass, SamTypeDeclPass}
  import io.joern.kotlin2cpg.{DefaultContentRootJarPath, Kotlin2Cpg, KtFileWithMeta}
  import org.jetbrains.kotlin.cli.jvm.compiler.{KotlinCoreEnvironment, KotlinToJVMBytecodeCompiler}
  import org.jetbrains.kotlin.com.intellij.openapi.util.Disposer
  import org.jetbrains.kotlin.com.intellij.psi.util.PsiTreeUtil

  import scala.jdk.CollectionConverters.*
  val language = "kotlin"
  val extension = ".kt"

  private given ValidationMode = ValidationMode.Disabled
  // The standard library that Joern's jar brings along, for its types.
  private val stdlib = List("", "-common", "-jdk8").map(s => DefaultContentRootJarPath(s"jars/kotlin-stdlib$s-1.9.0.jar", isResource = true))

  private def environment(root: Path, files: List[String], report: ScanReport): KotlinCoreEnvironment =
    CompilerAPI.makeEnvironment(files.map(root.resolve(_).toString), Nil, stdlib, new ErrorLoggingMessageCollector, report)
  private def dispose(e: KotlinCoreEnvironment): Unit = Disposer.dispose(e.getProjectEnvironment.getParentDisposable)

  protected def build(root: Path, files: List[String], report: ScanReport): Cpg = {
    val env = environment(root, files, report)
    try {
      val sources = env.getSourceFiles.asScala.toList.map { f =>
        val path = f.getVirtualFilePath
        KtFileWithMeta(f, root.relativize(Path.of(path)).toString, path)
      }
      // The compiler goes on after a syntax error, and Joern doesn't say so.
      for (f <- sources if PsiTreeUtil.hasErrorElements(f.f)) report.warn(Category.FileParse, "syntax error", Some(f.relativizedPath))
      val cpg = Cpg.empty
      new MetaDataPass(cpg, Languages.KOTLIN, root.toString).createAndApply()
      // Joern goes on without types if this fails. But then there are no callees, so nothing across files:
      // not an analysis to call complete.
      val types = KotlinToJVMBytecodeCompiler.INSTANCE.analyze(env).getBindingContext
      val pass = new AstCreationPass(sources, types, cpg, true, report) {
        override def runOnPart(d: DiffGraphBuilder, f: KtFileWithMeta, a: AstCreationPass.Accumulator): Unit =
          guarded(f.relativizedPath, report)(super.runOnPart(d, f, a))
      }
      pass.createAndApply()
      new SamTypeDeclPass(cpg, pass.samInfoEntries()).createAndApply()
      TypeNodePass.withRegisteredTypes(pass.usedTypes(), cpg).createAndApply()
      cpg
    } finally dispose(env)
  }

  override protected def overlays(cpg: Cpg): Unit = KotlinFixes.overlays(cpg)
  override protected def refine(cpg: Cpg, texts: SourceText): Unit = Kotlin2Cpg.postProcessingPass(cpg)

  protected def survives(root: Path, file: String): Boolean = {
    val env = environment(root, List(file), new ScanReport)
    try {
      env.getSourceFiles.asScala.foreach(f => PsiTreeUtil.hasErrorElements(f))
      KotlinToJVMBytecodeCompiler.INSTANCE.analyze(env)
      true
    } finally dispose(env)
  }
}

object PythonFrontend extends Frontend {
  import io.joern.pysrc2cpg.{CodeToCpg, EdgeBuilder, LineAndColumn, NodeBuilder, Py2Cpg}
  import io.joern.x2cpg.frontendspecific.pysrc2cpg.*
  val language = "python"
  val extension = ".py"

  // Two things that Joern's parser can't read, and what it can: a form feed at the start of a line cost the whole
  // file, and an except with several exceptions and no parentheses (Python 3.14) everything after it. Line numbers stay.
  private val formFeed = "(?m)^\\f+".r
  private val bareExcept = "(?m)^([ \\t]*+except[ \\t]++)([\\w.]++(?:[ \\t]*+,[ \\t]*+[\\w.]++)++)([ \\t]*+:)".r
  private def read(root: Path, file: String): String =
    bareExcept.replaceAllIn(formFeed.replaceAllIn(IOUtils.readEntireFile(root.resolve(file)), ""), "$1($2)$3")

  /** Statements that the parser gave up on; what follows them can be missing, too. */
  override protected def broken(cpg: Cpg): Iterator[String] =
    cpg.graph.nodes(NodeTypes.UNKNOWN).collect {
      case u: Unknown if u.parserTypeName.endsWith("ErrorStatement") => u.file.name.nextOption()
    }.flatten

  protected def build(root: Path, files: List[String], report: ScanReport): Cpg = {
    val cpg = Cpg.empty
    val diff = Cpg.newDiffGraphBuilder
    val nodes = new NodeBuilder(diff)
    nodes.metaNode(Languages.PYTHONSRC, version = "").root(root.toString + "/")
    val global = nodes.namespaceBlockNode(Constants.GLOBAL_NAMESPACE, Constants.GLOBAL_NAMESPACE, "N/A")
    nodes.typeNode(Constants.ANY, Constants.ANY)
    val any = nodes.typeDeclNode(Constants.ANY, Constants.ANY, "N/A", Nil, LineAndColumn(1, 1, 1, 1, 1, 1))
    new EdgeBuilder(diff).astEdge(any, global, 0)
    flatgraph.DiffGraphApplier.applyDiff(cpg.graph, diff)
    val inputs = files.map(f => (() => Py2Cpg.InputPair(read(root, f), f)): Py2Cpg.InputProvider)
    val names = java.util.IdentityHashMap[Py2Cpg.InputProvider, String]
    for ((i, f) <- inputs.zip(files)) names.put(i, f)
    new CodeToCpg(cpg, inputs, ValidationMode.Disabled, false, report) {
      override def runOnPart(d: DiffGraphBuilder, input: Py2Cpg.InputProvider): Unit =
        guarded(names.get(input), report)(super.runOnPart(d, input))
    }.createAndApply()
    cpg
  }

  override protected def refine(cpg: Cpg, texts: SourceText): Unit = {
    new ImportsPass(cpg).createAndApply()
    new PythonImports(cpg).createAndApply()
    new PythonParamTypes(cpg, texts.parameter).createAndApply()
    new PythonImportResolverPass(cpg).createAndApply()
    new PythonInheritanceNamePass(cpg).createAndApply()
    new DynamicTypeHintFullNamePass(cpg).createAndApply()
    new PythonTypeRecoveryPassGenerator(cpg).generate().foreach(_.createAndApply())
    new PythonTypeHintCallLinker(cpg).createAndApply()
    new PythonNames(cpg).createAndApply()
    new PythonCalls(cpg).createAndApply()
  }

  protected def survives(root: Path, file: String): Boolean = {
    new io.joern.pythonparser.PyParser().parse(read(root, file))
    true
  }
}

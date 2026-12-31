package warden.flow

import io.joern.dataflowengineoss.layers.dataflows.{OssDataFlow, OssDataFlowOptions}
import io.joern.x2cpg.X2Cpg
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.layers.LayerCreatorContext

/** A language: which files are its, and how its code property graph is built. */
trait Frontend {
  def language: String
  def extensions: Set[String]
  def build(src: String): Cpg

  /** The graph with the layers that data flow needs. */
  final def graph(src: String): Cpg = {
    val cpg = build(src)
    new OssDataFlow(new OssDataFlowOptions()).run(new LayerCreatorContext(cpg))
    cpg
  }
}

object Frontends {
  val all: List[Frontend] = List(JavaFrontend, KotlinFrontend, PythonFrontend)
}

object JavaFrontend extends Frontend {
  import io.joern.javasrc2cpg.{Config, JavaSrc2Cpg}
  val language = "java"
  val extensions = Set("java")
  def build(src: String): Cpg = {
    // Without Lombok's delombok: it is a process of its own on the upload's code, and when it
    // fails, Joern drops every Java file and still succeeds. An accessor Lombok would generate
    // is an unknown method then, and data flows through those.
    val cpg = JavaSrc2Cpg().createCpg(Config().withInputPath(src).withDelombokMode("no-delombok")).get
    X2Cpg.applyDefaultOverlays(cpg)
    cpg
  }
}

object KotlinFrontend extends Frontend {
  import io.joern.kotlin2cpg.{Config, Kotlin2Cpg}
  val language = "kotlin"
  val extensions = Set("kt")
  def build(src: String): Cpg = {
    val cpg = new Kotlin2Cpg().createCpg(Config().withInputPath(src)).get
    X2Cpg.applyDefaultOverlays(cpg)
    cpg
  }
}

object PythonFrontend extends Frontend {
  import io.joern.pysrc2cpg.{Py2CpgOnFileSystem, Py2CpgOnFileSystemConfig}
  import io.joern.x2cpg.frontendspecific.pysrc2cpg.*
  import io.joern.x2cpg.passes.callgraph.NaiveCallLinker
  val language = "python"
  val extensions = Set("py")
  def build(src: String): Cpg = {
    val cpg = new Py2CpgOnFileSystem().createCpg(Py2CpgOnFileSystemConfig().withInputPath(src)).get
    X2Cpg.applyDefaultOverlays(cpg)
    new ImportsPass(cpg).createAndApply()
    new PythonImportResolverPass(cpg).createAndApply()
    new PythonInheritanceNamePass(cpg).createAndApply()
    new DynamicTypeHintFullNamePass(cpg).createAndApply()
    new PythonTypeRecoveryPassGenerator(cpg).generate().foreach(_.createAndApply())
    new PythonTypeHintCallLinker(cpg).createAndApply()
    new NaiveCallLinker(cpg).createAndApply()
    cpg
  }
}

package warden.flow

import org.slf4j.event.Level
import org.slf4j.helpers.{AbstractLogger, BasicMDCAdapter, BasicMarkerFactory}
import org.slf4j.spi.SLF4JServiceProvider
import org.slf4j.{ILoggerFactory, IMarkerFactory, Logger, Marker}

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/** Where Joern's log goes: nowhere. Its messages quote names and code of the upload, and a scanner's log must not.
  * But the log is also the only place where Joern says that it left something out, so those warnings are kept as
  * facts (found through META-INF/services by SLF4J).
  */
object Log {
  /** What failed, without the message: that may quote the upload. */
  def where(e: Throwable): String =
    e.getClass.getName + e.getStackTrace.take(4).map(f => s" ${f.getClassName}:${f.getLineNumber}").mkString(" at", "", "")
}

object Dropped {

  /** Full names of the methods whose data flow Joern didn't compute (too many definitions). */
  val methods: java.util.Set[String] = ConcurrentHashMap.newKeySet[String]()

  /** Where Joern failed on a file or a method, a few of them. */
  val crashes: java.util.Set[String] = ConcurrentHashMap.newKeySet[String]()
  def crash(e: Throwable): Unit = if (crashes.size < 20) crashes.add(Log.where(e))

  /** How often the search was cut short: "Too many arguments…", "Too many new tasks in expansion…". */
  val searches = new AtomicInteger

  private[flow] def note(logger: String, message: String, args: Array[Object]): Unit =
    if (message != null && message.contains("has more than {} definitions")) // ReachingDefPass, by any subclass's name
      methods.add(if (args != null && args.nonEmpty) String.valueOf(args(0)) else "")
    else if (logger.endsWith(".TaskCreator") && message != null && message.startsWith("Too many"))
      searches.incrementAndGet()
}

class LogProvider extends SLF4JServiceProvider {
  private val loggers = new ILoggerFactory { def getLogger(name: String): Logger = new NoLogger(name) }
  private val markers = new BasicMarkerFactory
  private val mdc = new BasicMDCAdapter
  def getLoggerFactory: ILoggerFactory = loggers
  def getMarkerFactory: IMarkerFactory = markers
  def getMDCAdapter: org.slf4j.spi.MDCAdapter = mdc
  def getRequestedApiVersion: String = "2.0.99"
  def initialize(): Unit = ()
}

private class NoLogger(id: String) extends AbstractLogger {
  name = id
  protected def getFullyQualifiedCallerName: String = null
  protected def handleNormalizedLoggingCall(level: Level, marker: Marker, message: String, args: Array[Object], t: Throwable): Unit =
    Dropped.note(id, message, args)
  def isTraceEnabled = false
  def isTraceEnabled(m: Marker) = false
  def isDebugEnabled = false
  def isDebugEnabled(m: Marker) = false
  def isInfoEnabled = false
  def isInfoEnabled(m: Marker) = false
  def isWarnEnabled = true
  def isWarnEnabled(m: Marker) = true
  def isErrorEnabled = true
  def isErrorEnabled(m: Marker) = true
}

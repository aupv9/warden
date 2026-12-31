# Runs Opengrep over /src in batches, inside its sandbox (see opengrepDriver in
# opengrep.go): python3 -I -c <this file> <seconds> opengrep scan <flags> /src
#
# One Opengrep run reports nothing until it is done, so a single slow file could
# cost a scan all its results. Here a run that takes too long loses only its own
# files, which are then tried again in smaller groups. Files that are minified,
# bundled or very large come last, with less time per rule.
#
# Everything under /src is hostile. File names reach Opengrep as whole
# arguments that begin with /src/, never through a shell, so none can be taken
# for an option.
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time

EXIT_INCOMPLETE = 10  # sandbox.exitIncomplete: some files got no analysis at all
SLOTS = 2             # Opengrep runs at a time; the sandbox has two CPUs

# Code, by the names Opengrep goes by. Anything else is read by few, cheap rules.
CODE = set("""apex cls trigger bash sh c h cairo circom clj cljc cljs edn C c++ cc cpp cxx hh hpp hxx inl ipp
pcc tpp cr cs dart ex exs go hack hck java cjs js jsx mjs jl kt ktm kts cl el lisp lua ml mli php phtml tpl py
pyi ql qll R r rb rs scala scm sol swift ts tsx vb""".split())

# A file is heavy (LIGHT_FLAGS, last) when it is code and larger than BIG, or
# larger than DENSE with most of its bytes in lines longer than LONG_LINE.
BIG = 400_000
DENSE = 20_000
LONG_LINE = 1_000

# The light analysis. With --taint-intrafile Opengrep first reads the whole file
# in a step that --timeout doesn't stop: TinyMCE's 432 KB kept it busy for as
# long as it was let run, and take 14 s without. Every rule gets its turn, for a
# shorter time: with a threshold, those after the first slow ones never see the
# file. Parsing has the same limit, and a file that isn't parsed is seen by next
# to no rule: 2 s was too little for 1.6 MB of JavaScript on a busy machine.
LIGHT_DROPS = {"--taint-intrafile"}
LIGHT_FLAGS = {"--timeout": "5", "--timeout-threshold": "0"}

# A batch holds this much weight: about 100 CPU seconds of JavaScript.
BATCH_WEIGHT = 4_000_000
MAX_BATCHES = 24
HEAVY_WEIGHT = 700_000
MAX_ARG_BYTES = 1 << 20  # of file names per run; the kernel takes 2 MB
MIN_LIMIT = 150          # seconds an Opengrep run gets at least
FULL_LIMIT = 360         # and at most, the first time and when tried again:
RETRY_LIMIT = 240        # what is left has to be enough for its other files
MAX_SARIF = 256 << 20    # sarif.MaxFileBytes


class File:
    __slots__ = ("path", "size", "weight", "heavy")

    def __init__(self, path, size, code, heavy):
        self.path, self.size, self.heavy = path, size, heavy
        # Loading and cheap rules cost something for every file.
        self.weight = 1_000 + (size if code else size // 20)


class Batch:
    def __init__(self, files, light=False, depth=0):
        self.files, self.light, self.depth = files, light, depth


def option(cmd, name):
    return cmd[cmd.index(name) + 1]


def with_options(cmd, values):
    cmd = list(cmd)
    for name, value in values.items():
        cmd[cmd.index(name) + 1] = value
    return cmd


def dense(path):
    """Whether most of the file is in very long lines, whatever it is called."""
    total = long = line = 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 16):
            total += len(chunk)
            parts = chunk.split(b"\n")
            for part in parts[:-1]:
                line += len(part)
                if line > LONG_LINE:
                    long += line
                line = 0
            line += len(parts[-1])
    if line > LONG_LINE:
        long += line
    return long * 2 > total


def is_code(path):
    name = os.path.basename(path)
    if "." in name.lstrip("."):
        return name.rsplit(".", 1)[1] in CODE
    with open(path, "rb") as f:
        return f.read(2) == b"#!"


def walk(root, max_bytes):
    """The regular files Opengrep would find under root itself."""
    files = []
    for top, _, names in os.walk(root):
        for name in names:
            path = os.path.join(top, name)
            try:
                st = os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                    continue
                code = is_code(path)
                heavy = code and (st.st_size > BIG or st.st_size > DENSE and dense(path))
            except OSError as e:
                print("warden: can't read a file:", e.strerror, file=sys.stderr)
                code = heavy = False
                st = None
            files.append(File(path, st.st_size if st else 0, code, heavy))
    files.sort(key=lambda f: (-f.weight, f.path))
    return files


def spread(files, weight, limit):
    """Batches of about the same weight, each small enough for a command line."""
    if not files:
        return []
    total = sum(f.weight for f in files)
    names = sum(len(os.fsencode(f.path)) + 9 for f in files)
    n = max(1, min(limit, -(-total // weight)), -(-names * 5 // (MAX_ARG_BYTES * 4)))
    out = [[] for _ in range(min(n, len(files)))]
    load = [[0, 0, i] for i in range(len(out))]
    for f in files:  # largest first, each to the lightest batch it fits in
        size = len(os.fsencode(f.path)) + 9
        fits = [l for l in load if l[1] + size <= MAX_ARG_BYTES]
        if not fits:
            load.append([0, 0, len(out)])
            out.append([])
            fits = load[-1:]
        best = min(fits)
        best[0] += f.weight
        best[1] += size
        out[best[2]].append(f)
    return out


def split(files):
    """Two halves by weight: the few largest files, and all the others."""
    files = sorted(files, key=lambda f: (-f.weight, f.path))
    half, n, got = sum(f.weight for f in files) / 2, 0, 0
    while n < len(files) - 1 and (n == 0 or got + files[n].weight <= half):
        got += files[n].weight
        n += 1
    return files[:n], files[n:]


class Driver:
    def __init__(self, cmd, seconds):
        self.cmd = cmd[:-1]
        self.src = cmd[-1]
        self.out = option(cmd, "--output")
        self.jobs = option(cmd, "-j")
        self.deadline = time.monotonic() + seconds
        self.tmp = os.path.join(os.environ.get("HOME", "/tmp"), "warden-opengrep")
        self.lock = threading.Condition()
        self.queue = []
        self.running = 0
        self.runs = 0
        self.history = []         # one line for each run, for whoever looks into a slow scan
        self.finished = []        # what each finished run found, as files in tmp
        self.rules = {}           # rule id -> its entry in the SARIF
        self.seen = set()         # files that a finished run had
        self.reduced = []         # those of them that only got the light analysis
        self.lost = {"timeout": [], "tool_error": []}  # files that got none
        self.last_error = (0, "")
        self.fatal = None         # exit code: Opengrep can't run at all

    def left(self):
        return self.deadline - time.monotonic()

    def limit(self, batch):
        """How long batch may run: twice its share of what is left, and never so
        long that its files can't be tried again."""
        waiting = sum(f.weight for b in self.queue for f in b.files)
        mine = 1 + sum(f.weight for f in batch.files)
        share = self.left() * SLOTS * mine / (waiting + mine)
        return min(max(2 * share, MIN_LIMIT), FULL_LIMIT if batch.depth == 0 else RETRY_LIMIT, self.left())

    def run(self, batch, number, limit, jobs):
        """One Opengrep run. Returns "", "timeout" or "tool_error"."""
        work = os.path.join(self.tmp, str(number))
        os.makedirs(work)
        sarif, log = os.path.join(work, "result.sarif"), os.path.join(work, "log")
        cmd = with_options(self.cmd, {"--output": sarif, "-j": jobs, **(LIGHT_FLAGS if batch.light else {})})
        if batch.light:
            cmd = [a for a in cmd if a not in LIGHT_DROPS]
        targets = [f.path for f in batch.files] or [self.src]  # with none it would scan its working directory
        started = time.monotonic()
        try:
            with open(log, "wb") as f:
                p = subprocess.Popen(cmd + targets, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=f, env={**os.environ, "TMPDIR": work}, start_new_session=True)
            try:
                code = p.wait(limit)
            except subprocess.TimeoutExpired:
                code = None
            finally:
                # Opengrep starts its engine as a child: stop both, and whatever a
                # finished run left behind.
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p.wait()
            took = time.monotonic() - started
            line = "run %d: %d files%s, %.0f s of %.0f, %s" % (number, len(batch.files), " (light)" if batch.light else "",
                                                               took, limit, "out of time" if code is None else "exit %d" % code)
            print("warden: " + line, file=sys.stderr, flush=True)
            self.history.append(line)
            if code is None:
                return "timeout"
            error = self.collect(code, sarif, os.path.join(self.tmp, "%d.json" % number))
            if error is None:
                return ""
            with open(log, "rb") as f:
                f.seek(max(0, os.path.getsize(log) - 4096))
                tail = f.read().decode("utf-8", "replace")
            with self.lock:
                self.last_error = (code or 1, tail + "\n" + error)
                if code > 2:  # its command line or its rules are wrong: no file is to blame
                    self.fatal = code
            return "tool_error"
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def collect(self, code, sarif, dest):
        """Keeps a run's results, or returns why it has none."""
        if code not in (0, 2):
            return "opengrep exit %d" % code
        try:
            if os.path.getsize(sarif) > MAX_SARIF:
                return "opengrep wrote too much"
            with open(sarif, encoding="utf-8") as f:
                run = json.load(f)["runs"][0]
            notes = [n for i in run["invocations"] for n in i.get("toolExecutionNotifications", [])]
            # Opengrep exits 2 and says that it succeeded when its engine was killed.
            for n in notes:
                if n["descriptor"]["id"] == "SemgrepError":
                    return "opengrep: " + n["message"]["text"][:500]
            rules, results = run["tool"]["driver"]["rules"], run["results"]
            with open(dest, "w", encoding="utf-8") as f:
                json.dump([notes, results], f)
        except (OSError, ValueError, LookupError, TypeError, MemoryError, RecursionError) as e:
            return "opengrep wrote no usable SARIF: " + type(e).__name__
        with self.lock:
            for r in rules:
                self.rules.setdefault(r.get("id"), r)
            self.finished.append((dest, len(results)))
        return None

    def again(self, batch, why):
        """What becomes of a run's files when it failed. Needs the lock."""
        if self.fatal is not None or self.left() < MIN_LIMIT / 4:
            self.lost[why] += [f.path for f in batch.files]
        elif len(batch.files) > 1:
            light = batch.light or batch.depth > 0
            self.queue += [Batch(half, light, batch.depth + 1) for half in split(batch.files)]
        elif batch.files and not batch.light:
            self.queue.append(Batch(batch.files, True, batch.depth + 1))
        else:
            self.lost[why] += [f.path for f in batch.files]

    def worker(self):
        while True:
            with self.lock:
                while not self.queue and self.running:
                    self.lock.wait()
                if not self.queue:
                    return
                self.queue.sort(key=lambda b: (b.light, b.depth))
                batch = self.queue.pop(0)
                if self.fatal is not None or self.left() < 1:
                    self.lost["timeout"] += [f.path for f in batch.files]
                    continue
                self.runs += 1
                number, limit = self.runs, self.limit(batch)
                jobs = self.jobs if not self.queue and not self.running else "1"
                self.running += 1
            try:
                why = self.run(batch, number, limit, jobs)
            except Exception as e:  # a full /tmp, no more processes
                why = "tool_error"
                with self.lock:
                    self.last_error = (1, "warden: %s: %s" % (type(e).__name__, e))
            with self.lock:
                if why:
                    self.again(batch, why)
                else:
                    self.seen.update(f.path for f in batch.files)
                    if batch.light:
                        self.reduced += [f.path for f in batch.files]
                self.running -= 1
                self.lock.notify_all()

    def main(self):
        shutil.rmtree(self.tmp, ignore_errors=True)
        os.makedirs(self.tmp)
        files = walk(self.src, int(option(self.cmd, "--max-target-bytes")))
        normal, heavy = [f for f in files if not f.heavy], [f for f in files if f.heavy]
        self.queue = [Batch(b) for b in spread(normal, BATCH_WEIGHT, MAX_BATCHES)]
        self.queue += [Batch(b, light=True) for b in spread(heavy, HEAVY_WEIGHT, MAX_BATCHES)]
        self.queue = self.queue or [Batch([])]
        # The first start unpacks Opengrep into HOME: two at once would race.
        subprocess.run([self.cmd[0], "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=120, check=True)
        threads = [threading.Thread(target=self.worker) for _ in range(SLOTS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        # Nothing goes missing without a word, whatever went wrong above.
        lost = {f.path for f in files} - self.seen
        self.lost["tool_error"] = lost - set(self.lost["timeout"])
        if not self.finished and self.last_error[0]:
            print(self.last_error[1], file=sys.stderr)
            return self.last_error[0]
        self.write()
        n = sum(count for _, count in self.finished)
        print("Ran %d rules on %d files: %d findings." % (len(self.rules), len(self.seen), n), file=sys.stderr)
        if lost:
            print("warden: %d files not analyzed" % len(lost), file=sys.stderr)
            return EXIT_INCOMPLETE
        return 0

    def write(self):
        """One SARIF of all finished runs, one of them in memory at a time."""
        rel = lambda paths: sorted(os.path.relpath(p, self.src) for p in paths)
        driver = {"name": "Opengrep OSS", "rules": list(self.rules.values())}
        said = {"reduced": rel(self.reduced), "timeout": rel(self.lost["timeout"]), "tool_error": rel(self.lost["tool_error"]),
                "runs": self.history}
        with open(self.out, "w", encoding="utf-8") as f:
            f.write('{"version":"2.1.0","runs":[{"tool":%s,"properties":%s' %
                    (json.dumps({"driver": driver}), json.dumps({"warden": said})))
            for part, (head, tail) in enumerate(((',"invocations":[{"executionSuccessful":true,"toolExecutionNotifications":[', "]}]"),
                                                 (',"results":[', "]"))):
                f.write(head)
                first = True
                for path, _ in self.finished:
                    with open(path, encoding="utf-8") as g:
                        for item in json.load(g)[part]:
                            f.write(("" if first else ",") + json.dumps(item))
                            first = False
                f.write(tail)
            f.write("}]}")


if __name__ == "__main__":
    sys.exit(Driver(sys.argv[2:], float(sys.argv[1])).main())

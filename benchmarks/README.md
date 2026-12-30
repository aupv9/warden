# Detection benchmark

Measures what Warden's Opengrep scan finds and what it flags wrongly, on code whose answers are
known. CI runs it on every pull request (job `bench`) and fails when a result is worse than
[`thresholds.json`](thresholds.json).

## Run it

```sh
make bench                                    # fetch corpora and rules, build the image, run
make bench BENCH_ARGS="-parallel 3"           # three corpora at a time, one CPU each
MIRROR=.cache/mirror scripts/bench.sh         # measure the rules of an existing mirror
scripts/bench.sh -corpus warden               # one corpus only
scripts/bench.sh -local ~/bin/opengrep        # without Docker (and without the sandbox)
scripts/bench.sh -extra-args "--some-flag"    # try a flag Warden doesn't pass yet
scripts/bench.sh -update                      # accept the results: thresholds and the table below
```

It needs `git`, `jq`, `curl` and Docker. `reports/bench/` gets `results.md`, `results.json` (which
also lists every missed case and false alarm) and the SARIF files; `-rescore` scores those again
without a scan. Exit status: 0 passed, 1 a threshold was missed, 2 the run failed.

After a rule change that moves the results, run `-update` and commit the diff of `thresholds.json`:
it shows reviewers what the change costs and gains.

## Corpora

| Corpus | Code | Labels |
|---|---|---|
| `owasp-java` | [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) 1.2, every second case of each category and label | its expected-results CSV |
| `owasp-python` | [OWASP BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) 0.1, all of it | its expected-results CSV |
| `warden/<language>` | [`corpus/`](corpus): C#, Go, Java, JavaScript/TypeScript, Kotlin, PHP, Python, Ruby | `manifest.json` per language |
| `warden-interfile/<language>` | flows through two files, in the same directories | same; reported, never gated |

The OWASP projects are GPL, so they aren't in this repository: `scripts/bench.sh` fetches the commits
pinned in [`corpora.json`](corpora.json) into `.cache/bench` and checks the commit id of what it got.

Warden's corpus pairs vulnerable code with safe code that looks like it: the same query with a bound
parameter, an allowlist, an integer conversion. Kinds are `direct`, `helper` (the flow passes through
a function of the same file), `sanitized` and `interfile`. `bench:begin <id>` / `bench:end <id>`
comments delimit a case. The files end in `.txt` so that scanning this repository doesn't report
them. A class needs a vulnerable and a safe case in each language it covers, or the tool refuses it.

The corpus judges the rules, so it is written without looking at them, and a rule is never fitted to
it: add a case because real code looks like that. Labels follow what an attacker can do, not what a
scanner is expected to say.

## Method

- The command, the resource limits and the SARIF parser are the worker's own
  (`sandbox.Tools["opengrep"]`, `sandbox.Run`, `sarif.Parse`), so they can't drift from production.
- A case is detected when a finding starts inside it with a CWE of its class. Another CWE scores
  nothing, and more findings in the same case add nothing. The accepted CWEs are in
  `backend/cmd/warden-bench/score.go`.
- Recall is TP/(TP+FN), the false positive rate (FPR) FP/(FP+TN), and Youden their difference: 0
  for a tool that guesses, 100% for a perfect one. OWASP's published scores are the mean of the
  classes, the last column.
- Thresholds are 3 points below the measured recall and above the measured FPR per corpus and
  language, and 5 points for a class with at least 10 vulnerable and 10 safe cases. In Warden's
  corpus that means one lost case fails.

The mirror may hold one rule file per rule or one per language: rule ids and scores are the same, only
the load time differs. The results line says how many files there were.

A run that scans nothing is an error, and `-update` refuses a corpus without a single finding.

## Limits

- The OWASP cases are generated servlets and Flask handlers. They repeat a few patterns many times and
  are full of dead branches, so a high score doesn't transfer to a real code base, and scores
  aren't comparable with those of tools that ran the whole set or tuned rules for it.
- An OWASP case is a whole file: a finding for the wrong line but the right CWE still counts. In
  BenchmarkPython every handler sets a cookie, so one cookie rule flags all `securecookie` cases.
- Warden's corpus is small. A language's number says whether a class is covered at all, and a point
  of difference between two languages means nothing.
- Flows across files are out of reach for Opengrep. `warden-interfile` shows that limit; a hit there
  comes from a rule that flags the sink alone, which then flags the safe twin too.
- The CWE has to be right. Some upstream rules find the bug and label it as another (a shell command as
  CWE-94, `eval` as CWE-78, a tainted query as CWE-704). They count as missed, because Warden's filters
  and compliance reports would file them wrongly as well.
- Only code findings are measured: not secrets, dependencies or infrastructure code.

## Results

<!-- results:begin (written by warden-bench -update) -->
<!-- results:end -->

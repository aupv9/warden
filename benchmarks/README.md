# Detection benchmark

Measures what Warden's Opengrep scan finds and what it flags wrongly, on code whose answers are
known, and what the optional [Joern](#joern) scan adds. CI runs it on every pull request (job `bench`) and fails when a result is worse than
[`thresholds.json`](thresholds.json).

## Run it

```sh
make bench                                    # fetch corpora and rules, build the image, run
make bench BENCH_ARGS="-parallel 2"           # two corpora at a time, two CPUs each
MIRROR=.cache/mirror scripts/bench.sh         # measure the rules of an existing mirror
scripts/bench.sh -corpus warden               # one corpus only
scripts/bench.sh -local ~/bin/opengrep        # without Docker (and without the sandbox)
scripts/bench.sh -extra-args "--some-flag"    # try a flag Warden doesn't pass yet
scripts/bench.sh -update                      # accept the results: thresholds and the table below
```

It needs `git`, `jq`, `curl` and Docker. `reports/bench/` gets `results.md`, `results.json` (which
also lists every missed case and false alarm) and the SARIF files; `-rescore` scores those again
without a scan. Exit status: 0 passed, 1 a threshold was missed, 2 the run failed.

Two more modes measure the same rules and command on real code ([below](#real-cves)). They run
nightly, not on pull requests:

```sh
scripts/bench.sh cve                                        # all four CVE sets, about 15 minutes
scripts/bench.sh cve -corpus cve-java -cve CVE-2018-17297   # some CVEs; no thresholds
scripts/bench.sh cve -corpus cve-java -whole-projects       # also every file of each project: hours
scripts/bench.sh realworld -parallel 2                      # the projects with labelled findings, 1.5 hours or more
scripts/bench.sh fresh                                      # pick the CVEs of cve-fresh.json again (no scan)
```

Both `scripts/bench.sh` and `scripts/bench.sh cve` take `-tools opengrep,joern` ([below](#joern)).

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

Opengrep's timeouts and errors stand next to the scores. A rule that ran out of its few seconds on a
file finds nothing there, so on a busy machine recall drops for no real reason: `-update` refuses a run
with a timeout, and one with a corpus without a single finding. A run that scans nothing is an error.
A file that Opengrep could parse only in part isn't reported: its SARIF doesn't say so.

Files that got a shorter analysis, or none, are named too. A run on the benchmark cases that left files
out fails. On real code it keeps its results: a miss in such a file is counted apart from the misses of
the rules, and a labelled finding that is gone from one is left out of the score.

## Limits

- Benchmark cases are short and clear. On 61 findings of Warden's own rules in mature open-source
  projects, only 11 were right (judged by reading the code): a real scan needs triage, whatever the
  precision here says.
- The OWASP cases are generated servlets and Flask handlers. They repeat a few patterns many times and
  are full of dead branches, so a high score doesn't transfer to a real code base, and scores
  aren't comparable with those of tools that ran the whole set or tuned rules for it.
- An OWASP case is a whole file: a finding for the wrong line but the right CWE still counts. In
  BenchmarkPython every handler sets a cookie, so one cookie rule flags all `securecookie` cases.
- `owasp-python` counts 29 findings of `wdn.python.path-prefix-check` as false positives of `pathtraver`. They
  are right about the line (a directory compared as text, without "/" at its end), which isn't the flaw that the case is
  about. The other false positives there and in `xpathi` are mostly a list whose tainted element is dropped before use.
- Warden's corpus is small. A language's number says whether a class is covered at all, and a point
  of difference between two languages means nothing.
- Flows across files are out of reach for Opengrep. `warden-interfile` shows that limit; a hit there
  comes from a rule that flags the sink alone, which then flags the safe twin too. With Joern these cases
  have thresholds.
- The CWE has to be right. Some upstream rules find the bug and label it as another (a shell command as
  CWE-94, `eval` as CWE-78, a tainted query as CWE-704). They count as missed, because Warden's filters
  and compliance reports would file them wrongly as well.
- Only code findings are measured: not secrets, dependencies or infrastructure code.

## Results

<!-- results:begin (written by warden-bench -update) -->
2026-12-31, Opengrep 1.30.2, rules 332310ff1538e96d284a831c85d9f2211fdda65016da74c9fa8d5fad11333ae8 in 33 files, `python3 -I -c <opengrep_driver.py> 1320 opengrep scan --config /data/rules --disable-nosem --x-ignore-semgrepignore-files --no-git-ignore --max-target-bytes 5000000 --taint-intrafile --dataflow-traces --timeout 10 --timeout-threshold 20 -j 2 --sarif --output /out/result.sarif /src`

Opengrep reported no timeouts or errors.

| Corpus | TP | FN | FP | TN | Recall | FPR | Precision | Youden | Youden, mean of classes |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| owasp-java | 651 | 59 | 153 | 513 | 92% | 23% | 81% | 69% | 68% |
| owasp-python | 212 | 240 | 181 | 597 | 47% | 23% | 54% | 24% | 25% |
| warden-interfile/csharp (not gated) | 2 | 0 | 2 | 0 | 100% | 100% | 50% | 0% | 0% |
| warden-interfile/go (not gated) | 1 | 1 | 1 | 1 | 50% | 50% | 50% | 0% | 0% |
| warden-interfile/java (not gated) | 1 | 1 | 1 | 1 | 50% | 50% | 50% | 0% | 0% |
| warden-interfile/javascript (not gated) | 0 | 2 | 0 | 2 | 0% | 0% | - | 0% | 0% |
| warden-interfile/kotlin (not gated) | 0 | 2 | 0 | 2 | 0% | 0% | - | 0% | 0% |
| warden-interfile/php (not gated) | 0 | 2 | 0 | 2 | 0% | 0% | - | 0% | 0% |
| warden-interfile/python (not gated) | 2 | 0 | 2 | 0 | 100% | 100% | 50% | 0% | 0% |
| warden-interfile/ruby (not gated) | 0 | 2 | 0 | 2 | 0% | 0% | - | 0% | 0% |
| warden/csharp | 20 | 2 | 1 | 21 | 91% | 4% | 95% | 86% | 83% |
| warden/go | 16 | 1 | 7 | 11 | 94% | 39% | 70% | 55% | 60% |
| warden/java | 11 | 2 | 0 | 14 | 85% | 0% | 100% | 85% | 89% |
| warden/javascript | 20 | 3 | 6 | 17 | 87% | 26% | 77% | 61% | 62% |
| warden/kotlin | 16 | 5 | 0 | 21 | 76% | 0% | 100% | 76% | 71% |
| warden/php | 20 | 2 | 9 | 13 | 91% | 41% | 69% | 50% | 50% |
| warden/python | 21 | 1 | 8 | 15 | 96% | 35% | 72% | 61% | 59% |
| warden/ruby | 19 | 2 | 6 | 15 | 90% | 29% | 76% | 62% | 60% |

| Corpus | Class | TP | FN | FP | TN | Recall | FPR | Precision | Youden |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|
| owasp-java | cmdi | 63 | 0 | 32 | 31 | 100% | 51% | 66% | 49% |
| owasp-java | crypto | 65 | 0 | 0 | 58 | 100% | 0% | 100% | 100% |
| owasp-java | hash | 47 | 18 | 0 | 54 | 72% | 0% | 100% | 72% |
| owasp-java | ldapi | 14 | 0 | 7 | 9 | 100% | 44% | 67% | 56% |
| owasp-java | pathtraver | 65 | 2 | 27 | 41 | 97% | 40% | 71% | 57% |
| owasp-java | securecookie | 18 | 0 | 0 | 16 | 100% | 0% | 100% | 100% |
| owasp-java | sqli | 132 | 4 | 60 | 56 | 97% | 52% | 69% | 45% |
| owasp-java | trustbound | 20 | 22 | 6 | 16 | 48% | 27% | 77% | 20% |
| owasp-java | weakrand | 109 | 0 | 0 | 138 | 100% | 0% | 100% | 100% |
| owasp-java | xpathi | 8 | 0 | 2 | 8 | 100% | 20% | 80% | 80% |
| owasp-java | xss | 110 | 13 | 19 | 86 | 89% | 18% | 85% | 71% |
| owasp-python | cmdi | 13 | 0 | 7 | 0 | 100% | 100% | 65% | 0% |
| owasp-python | codeinj | 20 | 0 | 33 | 0 | 100% | 100% | 38% | 0% |
| owasp-python | deserialization | 18 | 0 | 12 | 24 | 100% | 33% | 60% | 67% |
| owasp-python | hash | 54 | 17 | 0 | 80 | 76% | 0% | 100% | 76% |
| owasp-python | ldapi | 7 | 9 | 0 | 13 | 44% | 0% | 100% | 44% |
| owasp-python | pathtraver | 27 | 38 | 38 | 65 | 42% | 37% | 42% | 5% |
| owasp-python | redirect | 9 | 4 | 3 | 18 | 69% | 14% | 75% | 55% |
| owasp-python | securecookie | 24 | 0 | 15 | 0 | 100% | 100% | 62% | 0% |
| owasp-python | sqli | 5 | 0 | 0 | 11 | 100% | 0% | 100% | 100% |
| owasp-python | trustbound | 0 | 18 | 0 | 19 | 0% | 0% | - | 0% |
| owasp-python | weakrand | 0 | 99 | 0 | 227 | 0% | 0% | - | 0% |
| owasp-python | xpathi | 27 | 24 | 37 | 98 | 53% | 27% | 42% | 26% |
| owasp-python | xss | 0 | 31 | 16 | 42 | 0% | 28% | 0% | -28% |
| owasp-python | xxe | 8 | 0 | 20 | 0 | 100% | 100% | 29% | 0% |
<!-- results:end -->

## Real CVEs

`scripts/bench.sh cve` scans code that had a published vulnerability and asks whether a finding of the
right class is at the function that the fix changed. Two data sets are other people's; the other two are
Warden's own ([below](#cves-that-nobody-has-worked-on)):

| Set | Data set | CVEs | Used by | Licence |
|---|---|--:|---|---|
| `cve-java` | [CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java) | 120 | [IRIS](https://arxiv.org/html/2405.17238v3) | MIT |
| `cve-python` | [PySASTBench](https://github.com/Victor725/PySASTBench) | 108 | [PyFlow](https://arxiv.org/html/2608.07026) | none in the repository; its archive on Zenodo is CC BY 4.0 |

Nothing of these two is in this repository. `scripts/bench.sh` fetches them at the commits in
[`cve.json`](cve.json), and the tool then takes the labelled files of each project out of git, at the
vulnerable and the fixed commit. All of it is untrusted: there is no checkout, links and submodules
stay behind, sizes and paths are checked, and nothing is built or run.

What counts:

- Java, as in the IRIS paper: a finding of the class whose line, or any step of whose data flow, is in
  a labelled method. Test files don't count.
- Python, as in PySASTBench's own script: a finding of the class whose line is in the labelled
  function. A label without a function is the whole file.
- The fixed version counts the other way: the same finding there is a false positive.
- "Right function, any CWE" is the lenient number. The CWEs that a class accepts are the ones of the
  cases above (`score.go`).

What differs from the papers, so read a comparison as a rough one:

- Only the labelled files are scanned; the papers scan whole projects. Opengrep's analysis ends at the file, so the rest of the project
  adds no finding in them; `-whole-projects` checks that and gives the number of alerts.
- IRIS scores only the vulnerable versions. Its false discovery rate counts every alert outside the
  labelled methods as false, which is an upper bound.
- PySASTBench names versions in words or not at all. The commits in
  [`cve-python-pins.json`](cve-python-pins.json) were chosen here, from each project's tags and history,
  by looking for the fix in the labelled function. In 8 CVEs there is no fixed version in the pins (the
  paper has 10), and in 7 the fix is outside the labelled function, so a finding stays there and counts
  as a false positive.
- 6 Python labels name no function as written (a method without its class). They are matched by the last
  part of the name, which the script of the data set doesn't do.
- A CVE is left out, and counted as left out, when nothing is labelled or nothing can be fetched.

24 of the 113 Java projects were also scanned whole (4.4 million lines, in random order but for the first;
one more, `hl7.fhir.core`, was given up after 15 minutes). Every verdict was the one of the labelled
files. They gave 109 alerts of the CVE's class and 408 findings of High or above, 0.9 per 10,000 lines.
In the 13 projects with an alert, 67% on average were outside the labelled methods, which is IRIS's false
discovery rate; the sample is too small to set against the table below.

Published numbers for the same CVEs, copied from the papers' tables:

| Java, 120 CVEs (IRIS, Table 1) | Found | Average false discovery rate |
|---|--:|--:|
| CodeQL 2.15.3 | 27 (22.5%) | 90.0% |
| IRIS with GPT-4 | 55 (45.8%) | 84.8% |

| Python, 108 CVEs (PyFlow, Table 4) | Precision | Recall | F1 |
|---|--:|--:|--:|
| Bandit | 60.0% | 27.8% | 38.0% |
| CodeQL 2.20.0 | 72.3% | 31.8% | 44.2% |
| Semgrep 1.101.0 | 65.7% | 40.7% | 50.3% |
| PyFlow | 71.2% | 48.1% | 57.5% |

Most Python CVEs are found by rules that report every `eval`, `pickle.load` or shell call, which are at
most Medium. The column "High or above" is what a gate on High would have stopped.

[`cve-misses.json`](cve-misses.json) gives one main reason for each missed CVE. The reasons come from one
reading of the labelled functions and the fix, by an AI agent, without a second reader; a flow was
followed into other files only as far as needed to choose. Use the counts, and check a single entry
before building on it.

<!-- cve-results:begin (written by warden-bench -update) -->
2026-12-31, Opengrep 1.30.2, rules 332310ff1538e96d284a831c85d9f2211fdda65016da74c9fa8d5fad11333ae8 in 33 files, `python3 -I -c <opengrep_driver.py> 1320 opengrep scan --config /data/rules --disable-nosem --x-ignore-semgrepignore-files --no-git-ignore --max-target-bytes 5000000 --taint-intrafile --dataflow-traces --timeout 10 --timeout-threshold 20 -j 2 --sarif --output /out/result.sarif /src`

Opengrep reported: cve-python: Shorter analysis ×2; fresh-python: Timeout ×1. **Some findings were lost to timeouts or errors of this run: the recall is a lower bound.**

| Data set | CWE | CVEs | Found | Found, High or above | Right function, any CWE | Fixed versions | Still flagged | Recall | Precision |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|
| cve-java | 22 | 53 | 19 | 13 | 19 | 50 | 8 | 36% | 70% |
| cve-java | 78 | 13 | 1 | 0 | 2 | 13 | 0 | 8% | 100% |
| cve-java | 79 | 29 | 1 | 1 | 3 | 28 | 2 | 3% | 33% |
| cve-java | 94 | 18 | 3 | 0 | 4 | 16 | 3 | 17% | 50% |
| cve-java | all | 113 | 24 | 14 | 28 | 107 | 13 | 21% | 65% |
| cve-python | 22 | 29 | 14 | 14 | 15 | 28 | 6 | 48% | 70% |
| cve-python | 77 | 8 | 8 | 3 | 8 | 6 | 5 | 100% | 62% |
| cve-python | 78 | 9 | 7 | 2 | 8 | 9 | 4 | 78% | 64% |
| cve-python | 79 | 22 | 8 | 4 | 8 | 22 | 5 | 36% | 62% |
| cve-python | 89 | 10 | 2 | 0 | 3 | 9 | 1 | 20% | 67% |
| cve-python | 94 | 20 | 13 | 2 | 19 | 19 | 3 | 65% | 81% |
| cve-python | 502 | 10 | 7 | 0 | 8 | 7 | 5 | 70% | 58% |
| cve-python | all | 108 | 59 | 25 | 69 | 100 | 29 | 55% | 67% |
| fresh-java | 22 | 11 | 2 | 1 | 3 | 11 | 1 | 18% | 67% |
| fresh-java | 77 | 1 | 0 | 0 | 0 | 1 | 0 | 0% | - |
| fresh-java | 78 | 2 | 0 | 0 | 1 | 2 | 0 | 0% | - |
| fresh-java | 79 | 14 | 0 | 0 | 0 | 14 | 0 | 0% | - |
| fresh-java | 89 | 9 | 1 | 1 | 2 | 9 | 0 | 11% | 100% |
| fresh-java | 94 | 3 | 0 | 0 | 0 | 3 | 0 | 0% | - |
| fresh-java | 502 | 9 | 5 | 0 | 6 | 9 | 3 | 56% | 62% |
| fresh-java | 611 | 8 | 3 | 3 | 3 | 8 | 2 | 38% | 60% |
| fresh-java | 918 | 3 | 0 | 0 | 0 | 3 | 0 | 0% | - |
| fresh-java | all | 60 | 11 | 5 | 15 | 60 | 6 | 18% | 65% |
| fresh-python | 22 | 20 | 3 | 1 | 5 | 20 | 1 | 15% | 75% |
| fresh-python | 77 | 2 | 1 | 1 | 2 | 2 | 1 | 50% | 50% |
| fresh-python | 78 | 4 | 0 | 0 | 0 | 4 | 0 | 0% | - |
| fresh-python | 79 | 8 | 0 | 0 | 0 | 8 | 0 | 0% | - |
| fresh-python | 89 | 4 | 2 | 1 | 2 | 4 | 0 | 50% | 100% |
| fresh-python | 94 | 4 | 1 | 0 | 1 | 4 | 1 | 25% | 50% |
| fresh-python | 502 | 7 | 3 | 0 | 3 | 7 | 2 | 43% | 60% |
| fresh-python | 918 | 10 | 0 | 0 | 2 | 10 | 0 | 0% | - |
| fresh-python | 1336 | 1 | 0 | 0 | 1 | 1 | 0 | 0% | - |
| fresh-python | all | 60 | 10 | 3 | 16 | 60 | 5 | 17% | 67% |

cve-java: 120 CVEs, 7 left out (the data set labels no function: 5; the vulnerable version has none of the labelled files: 2). 6 of the scored ones have no fixed version.
In 3 the vulnerable version has none of the labelled functions, so no finding can count.

cve-python: 108 CVEs, 0 left out. 8 of the scored ones have no fixed version.
6 have a label that names no function as written; it was matched by its last part, and 2 of them were found.

fresh-java: 60 CVEs, 0 left out. 0 of the scored ones have no fixed version.

fresh-python: 60 CVEs, 0 left out. 0 of the scored ones have no fixed version.

| Why a CVE is missed | cve-java | cve-python |
|---|--:|--:|
| Opengrep gave up on a rule or a part of a labelled file | 0 | 0 |
| `cross-file`: the input and the dangerous call are in different files of the project | 16 | 13 |
| `source-sink`: both are in one file, and the rules don't know the source or the call | 10 | 16 |
| `library`: the input is an argument of the library's own public API, so no source is in the project | 7 | 9 |
| `weak-check`: there is a check or an escape, and the flaw is in it | 31 | 1 |
| `logic`: no flow into a dangerous call: a missing permission, a design or configuration flaw | 15 | 2 |
| `template`: the output is in a template or in browser code | 3 | 3 |
| `cwe`: a rule reports the place with a CWE of another class | 1 | 5 |
| `label`: the labelled functions are missing in the vulnerable version or have nothing to do with the flaw | 6 | 0 |
| not read yet | 0 | 0 |
<!-- cve-results:end -->

### CVEs that nobody has worked on

The misses in the two sets above were read, and they decided what was built next, so their numbers no longer
say how the rules do on unseen code. `fresh-java` and `fresh-python` are for that. **Whoever writes rules
must not open [`cve-fresh.json`](cve-fresh.json), the code behind it or a list of what is missed in it.** Once somebody has,
the set is spent, and a new one is needed (another seed, later advisories).

The selection was fixed, and committed, before any of it was scanned. `scripts/bench.sh fresh` applies it:

1. All advisories of [OSV](https://osv.dev)'s Maven and PyPI dumps (CC BY 4.0) that aren't withdrawn and name exactly
   one CVE; the advisories of one CVE are read as one.
2. First published from 2024-01-01 to 2026-12-30.
3. A CWE that the tool scores: 22, 77, 78, 79, 89, 94, 502, 611, 918 or 1336. With several, the first one
   listed is the CVE's.
4. Exactly one commit on github.com among the references, by its full id. With several it isn't clear which one is
   the fix, or which branch it is for.
5. Not a CVE of `cve-java` or `cve-python`, and not a repository of theirs or in
   [`cve-fresh-exclude.json`](cve-fresh-exclude.json): the projects that rules were written against, and those read
   afterwards. Repositories compare by name without the owner, so that a fork or a moved one is excluded too.
6. The rest is put in the order of SHA-256("warden-fresh-1 " + CVE id), and taken from the top until there
   are 60 per language. A CVE is passed over when
   - its repository, by name, is already in the set (Java is picked first);
   - the commit can't be fetched in three tries;
   - the commit is a merge, or has no parent;
   - it changes no source file of the language outside tests, vendored and generated code (the
     `code_context` that Warden gives an issue), or more than 10;
   - no function that the parent has is changed.

The labels are mechanical too: the vulnerable version is the commit's parent, the fixed version the commit, and
the labels are the functions of the parent whose lines differ from, or are missing in, the fix. Lines
are compared without indentation, and blank lines and lines with only a comment don't count. A line belongs to the innermost function
around it; imports, fields, decorators and annotations above a method belong to none. No one looks at a CVE
to put it in or leave it out, and a CVE isn't replaced because of what a scan says.

What the rules left, from the dumps of 2026-12-31 (their SHA-256 is in the list):

| | Java | Python |
|---|--:|--:|
| CVEs with an advisory that isn't withdrawn and names only this CVE | 7237 | 6990 |
| first published from 2024-01-01 to 2026-12-30 | 2423 | 4234 |
| with a CWE that the tool scores | 734 | 1473 |
| with exactly one commit on github.com, by its full id | 262 | 756 |
| not known from the older sets or the excluded repositories | 236 | 631 |
| looked at, in random order, until the set was full | 135 | 113 |
| passed over: the repository is already in the set | 38 | 24 |
| passed over: the commit can't be fetched | 0 | 2 |
| passed over: a merge, or no parent | 10 | 3 |
| passed over: no such source file changed | 14 | 6 |
| passed over: more than 10 changed | 7 | 10 |
| passed over: no function of the parent changed | 6 | 8 |
| **in the set** | **60** | **60** |

The results stand in the table above. How to read them:

- The rules for broken checks and the wider Java and Python sources, written without a look at the CVEs of any set (only the shares of the reasons above decided what to write), brought 2 more
  CVEs in Java and 3 in Python (9 to 11 and 7 to 10), and lost none. In the older sets it was 8 and 6, and none lost. Of
  these 19, the fixed version of 16 has no finding.
- 60 CVEs per language are few. A recall of 18% has a 95% interval of about 11 to 30%, and a class with a handful of CVEs says
  nothing. Compare two versions of the rules by the CVEs that changed, not by the percentages.
- Both sets are scored like the older one of their language: in Java any step of a flow counts, in Python only the line of the finding.
- The labels hold up against labels made with care. On 87 fix commits of `cve-java` the same method gives 280
  functions, 225 of them also labelled there, with an overlap in 85 of the 87 CVEs. Scored with its labels
  instead of the data sets' own, the same scan finds 8 instead of 10 of 85 CVEs of `cve-java`, and 18 of 33 of `cve-python`
  either way (the CVEs with one usable fix commit).
- So the lower recall in Python than in `cve-python` comes mostly from which CVEs are in the set, not from the
  labels. Why these are harder wasn't looked into, on purpose.
- A fix often changes more than the flaw: a new parameter, a caller, a cleanup. A finding of the right class in such a function counts as found.
  The other way round, a flaw in a function that the fix doesn't touch, in a template or in a decorator can't be found here.
- The fixed version counts as safe although the commit may not fix all of it, or leaves a call that is
  still risky by itself. That lowers the precision.
- The CWE is the advisory's, and advisories are sometimes wrong.
- CVEs with several commits, a merge commit or only a pull request are missing, and so are the projects that
  fix in silence.
- Nobody checked whether a pattern rule could find a CVE at all; some may be a missing permission or a design flaw.
- "Unseen" means by the people and agents who work on the rules. A language model that helps to write them may
  know some of the CVEs from its training.

## Findings in mature projects

`scripts/bench.sh realworld` scans whole open-source projects, at the commits named in
`realworld/labels-<group>.json`. Each label is a finding that somebody read:

```json
{"repo": "owner/name", "commit": "<40 hex digits>", "rule": "…", "path": "…", "line": 95,
 "severity": "high", "verdict": "right", "why": "one sentence"}
```

`right` means a careful reviewer would want it fixed there; `wrong` means the code is safe because of a
check, a constant or its context; `unsure` counts for nothing. The report gives the precision of the High
and Critical findings, how many of them nobody has read, and how many there are per 10,000 lines of code.
The thresholds are per labels file: "recall" is the share of the right findings that are still High or
above, and "FPR" the share of the wrong ones. A finding is a rule at a line, so new code at another
commit needs new labels.

<!-- realworld-results:begin (written by warden-bench -update) -->
2026-12-31, Opengrep 1.30.2, rules 332310ff1538e96d284a831c85d9f2211fdda65016da74c9fa8d5fad11333ae8 in 33 files, `python3 -I -c <opengrep_driver.py> 1320 opengrep scan --config /data/rules --disable-nosem --x-ignore-semgrepignore-files --no-git-ignore --max-target-bytes 5000000 --taint-intrafile --dataflow-traces --timeout 10 --timeout-threshold 20 -j 2 --sarif --output /out/result.sarif /src`

Opengrep reported: realworld.BookStackApp__BookStack-173fd868bc41: Other syntax error ×2; realworld.BookStackApp__BookStack-173fd868bc41: Shorter analysis ×14; realworld.BookStackApp__BookStack-173fd868bc41: Syntax error ×11; realworld.BookStackApp__BookStack-173fd868bc41: Timeout ×8; realworld.OrchardCMS__OrchardCore-99e5a5f2d5e7: Internal matching error ×1; realworld.OrchardCMS__OrchardCore-99e5a5f2d5e7: Not analyzed, out of time ×6740; realworld.OrchardCMS__OrchardCore-99e5a5f2d5e7: Syntax error ×78; realworld.OrchardCMS__OrchardCore-99e5a5f2d5e7: Timeout ×10; realworld.TryGhost__Ghost-161d7cb4e42f: Not analyzed, out of time ×5; realworld.TryGhost__Ghost-161d7cb4e42f: Other syntax error ×1; realworld.TryGhost__Ghost-161d7cb4e42f: Shorter analysis ×1; realworld.TryGhost__Ghost-161d7cb4e42f: Syntax error ×76; realworld.TryGhost__Ghost-161d7cb4e42f: Timeout ×14; realworld.bitwarden__android-f4f84af7a8b3: Internal matching error ×6; realworld.bitwarden__android-f4f84af7a8b3: Syntax error ×38; realworld.bitwarden__server-927625a8e0c9: Other syntax error ×1; realworld.bitwarden__server-927625a8e0c9: Syntax error ×69; realworld.discourse__discourse-a646047fa723: Internal matching error ×14; realworld.discourse__discourse-a646047fa723: Not analyzed, out of time ×9889; realworld.discourse__discourse-a646047fa723: Other syntax error ×499; realworld.discourse__discourse-a646047fa723: Syntax error ×53; realworld.discourse__discourse-a646047fa723: Timeout ×27; realworld.filebrowser__filebrowser-833d908884d5: Syntax error ×2; realworld.getredash__redash-9c5f14bc6e26: Syntax error ×20; realworld.go-gitea__gitea-c1aad5808596: Syntax error ×11; realworld.gotify__server-7a747e80e8a8: Syntax error ×7; realworld.halo-dev__halo-ee52cd97d6c9: Other syntax error ×7; realworld.halo-dev__halo-ee52cd97d6c9: Syntax error ×11; realworld.healthchecks__healthchecks-5be35706cf0a: Other syntax error ×3; realworld.healthchecks__healthchecks-5be35706cf0a: Shorter analysis ×5; realworld.healthchecks__healthchecks-5be35706cf0a: Syntax error ×86; realworld.healthchecks__healthchecks-5be35706cf0a: Timeout ×2; realworld.jellyfin__jellyfin-d812dd316f22: Lexical error ×2; realworld.jellyfin__jellyfin-d812dd316f22: Syntax error ×13; realworld.ktorio__ktor-samples-2725b11d1e6e: Other syntax error ×1; realworld.ktorio__ktor-samples-2725b11d1e6e: Shorter analysis ×1; realworld.ktorio__ktor-samples-2725b11d1e6e: Syntax error ×7; realworld.lobsters__lobsters-3eef2f6151c7: Other syntax error ×1; realworld.lobsters__lobsters-3eef2f6151c7: Syntax error ×11; realworld.mastodon__mastodon-aa681189f3ef: Other syntax error ×188; realworld.mastodon__mastodon-aa681189f3ef: Syntax error ×11; realworld.mealie-recipes__mealie-efc9de66ce18: Other syntax error ×1; realworld.mealie-recipes__mealie-efc9de66ce18: Syntax error ×34; realworld.miniflux__v2-39078c520d6c: Syntax error ×36; realworld.monicahq__monica-2f9b39887133: Lexical error ×1; realworld.monicahq__monica-2f9b39887133: Shorter analysis ×1; realworld.monicahq__monica-2f9b39887133: Syntax error ×17; realworld.outline__outline-8f4ed21880ac: Syntax error ×14; realworld.paperless-ngx__paperless-ngx-ec954f8008a5: Syntax error ×35; realworld.phpmyadmin__phpmyadmin-d091662b51f9: Syntax error ×17; realworld.searxng__searxng-66aa12c6f5fa: Other syntax error ×4; realworld.searxng__searxng-66aa12c6f5fa: Shorter analysis ×2; realworld.searxng__searxng-66aa12c6f5fa: Syntax error ×42; realworld.searxng__searxng-66aa12c6f5fa: Timeout ×3; realworld.symfony__demo-2057831c670e: Syntax error ×2; realworld.usememos__memos-33c4e2df26bc: Syntax error ×14. **Some findings were lost to timeouts or errors of this run: the recall is a lower bound.**

| Labels | Right, High | Wrong, High | Precision of High | Right, no longer High | Wrong, no longer High |
|---|--:|--:|--:|--:|--:|
| realworld/backend | 3 | 6 | 33% | 0 | 56 |
| realworld/web | 1 | 2 | 33% | 2 | 336 |

| Project | Lines | High findings | Right | Wrong | Unsure | Unlabelled | High per 10,000 lines |
|---|--:|--:|--:|--:|--:|--:|--:|
| BookStackApp/BookStack | 276387 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| OrchardCMS/OrchardCore | 923336 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| TryGhost/Ghost | 1406776 | 1 | 0 | 0 | 0 | 1 | 0.0 |
| apache/shiro | 104825 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| bitwarden/android | 491506 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| bitwarden/server | 2418382 | 1 | 0 | 0 | 0 | 1 | 0.0 |
| discourse/discourse | 2376599 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| filebrowser/filebrowser | 29727 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| getredash/redash | 120638 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| go-gitea/gitea | 568728 | 2 | 0 | 0 | 0 | 2 | 0.0 |
| gotify/server | 26539 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| halo-dev/halo | 415944 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| healthchecks/healthchecks | 48512 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| jellyfin/jellyfin | 380679 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| ktorio/ktor-samples | 13887 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| lobsters/lobsters | 36518 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| macrozheng/mall | 85204 | 2 | 2 | 0 | 0 | 0 | 0.2 |
| mastodon/mastodon | 302509 | 1 | 0 | 0 | 0 | 1 | 0.0 |
| mealie-recipes/mealie | 163885 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| miniflux/v2 | 96926 | 2 | 0 | 1 | 0 | 1 | 0.2 |
| monicahq/monica | 577075 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| outline/outline | 425040 | 1 | 1 | 0 | 0 | 0 | 0.0 |
| paperless-ngx/paperless-ngx | 249262 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| phpmyadmin/phpmyadmin | 279745 | 6 | 0 | 6 | 0 | 0 | 0.2 |
| searxng/searxng | 60198 | 1 | 0 | 1 | 0 | 0 | 0.2 |
| spring-projects/spring-petclinic | 4324 | 1 | 1 | 0 | 0 | 0 | 2.3 |
| symfony/demo | 4779 | 0 | 0 | 0 | 0 | 0 | 0.0 |
| usememos/memos | 286786 | 1 | 0 | 0 | 0 | 1 | 0.0 |
| all | 12174716 | 19 | 4 | 8 | 0 | 7 | 0.0 |

Precision of High findings that are labelled right or wrong: 33% of 12. 0 projects couldn't be fetched or scanned.
160 labelled findings are gone from files that Opengrep didn't analyze in full; they aren't in the tables.
<!-- realworld-results:end -->

### Projects the rules weren't tuned on, 2026-12-31

The labelled projects above are the ones whose wrong findings the rules were changed for, so their
precision says little about the next project. 16 others (apollo, Sentinel, thunderbird-android, Radarr,
duplicati, koel, firefly-iii, gogs, caddy, uptime-kuma, umami, hedgedoc, netbox, wagtail, forem, redmine)
were chosen before any result and scanned with the rules before and after that change, and again with the wider Java and
Python rules. Findings of High or above in application code (no tests, no vendored files):

| | Before | After | With the wider Java and Python rules |
|---|--:|--:|--:|
| Findings | 426 | 49 | 51 |
| Right | 6 | 5 | 5 |
| Unsure | 5 | 5 | 5 |
| Wrong | 131 | 39 | 41 |
| `check-unscoped-find`, of which only a sample of 30 was read: none clearly right | 284 | 0 | 0 |

No flaw was lost: the sixth right finding was a second rule at the same line. So about one High finding in
ten is right on such projects, at about three per project. The wider rules found nothing right here: they gave five new
findings in application code, two High and three Medium, all wrong. What they bring shows only in the CVEs above. An AI agent read the findings, without a second
reader, before it saw which of them the new rules keep. The rules must not be tuned on these projects; once
they are, a new set is needed.

## Baselines, 2026-12-30

Where detection stood before v0.8's own rules, as recall / false positive rate:

| Corpus | v0.7 mirror | all upstream | all upstream, `--taint-intrafile` | with Warden's rules (the table above) |
|---|--:|--:|--:|--:|
| owasp-java | 0% / 0% | not measured | 92% / 23% | 92% / 23% |
| owasp-python | 32% / 14% | not measured | 32% / 14% | 43% / 17% |
| warden/csharp | 0% / 0% | 27% / 0% | 27% / 0% | 91% / 4% |
| warden/go | 59% / 33% | 47% / 33% | 53% / 33% | 94% / 39% |
| warden/java | 0% / 0% | 38% / 0% | 46% / 0% | 85% / 0% |
| warden/javascript | 61% / 26% | 61% / 26% | 70% / 26% | 87% / 30% |
| warden/kotlin | 0% / 0% | 10% / 0% | 10% / 0% | 76% / 0% |
| warden/php | 0% / 0% | 46% / 36% | 59% / 36% | 91% / 46% |
| warden/python | 64% / 35% | 64% / 35% | 68% / 35% | 96% / 35% |
| warden/ruby | 0% / 0% | 48% / 29% | 62% / 29% | 90% / 33% |

- Opengrep 1.30.2, opengrep-rules at `f1d2b562b414`. "v0.7 mirror" is what `sync-mirror.sh` shipped: the
  security rules of 8 directories and `rules/opengrep/warden.yml`. "All upstream" takes the same filter
  over every language directory.
- Two of the ten Go detections of the v0.7 mirror (`cmdi`) come from a guardrail for Warden's own code in
  `warden.yml`. Two other rules of that file don't load ("invalid language generic").
- Layout: one rule file per language (9 and 23 files). With one file per rule, "all upstream" with
  `--taint-intrafile` scored the same on both OWASP sets.
- The first three columns were measured with `-local` on a
  machine under heavy load (load average 30 to 40 on 4 cores). Opengrep reported no timeout in any of
  them, so the scores stand; scan times don't. `warden` with `--taint-intrafile` was repeated in the
  sandbox image, with identical scores.

## Joern

Joern follows data from file to file, in Java, Kotlin and Python. It is optional in Warden, so it is optional here:

```sh
scripts/bench.sh -tools opengrep,joern                       # the benchmark cases
scripts/bench.sh cve -tools opengrep,joern -flow-sample -parallel 2   # Joern on a random sample of the CVEs: 2 to 4 hours
scripts/bench.sh cve -tools opengrep,joern -parallel 2       # on all of them: a day
scripts/bench.sh cve -tools joern -flow-scans 20             # only make the next 20 scans
scripts/bench.sh cve -tools opengrep,joern -flow-scans 0     # only score the scans there are
```

`-joern-image` names a local image; without it `scanners/joern/Dockerfile` is built. Each scan's result is kept in `.cache/bench/flow`, under
a hash of the code, the image (its rules are inside), the command and its limits, so a run that was stopped goes on where it was, and a change
of any of these scans again. How Joern ended is a result too: a scan that ran out of time or memory isn't tried again without `-flow-retry`.
Errors of Docker or of a download are never kept. A project's files are deleted after its scan. A scan has 2 CPUs and 4 GB, so `-parallel 2` needs
a machine with 4 CPUs and more than 8 GB.

What is different from Opengrep's part:

- A flow can go through any file, so Joern gets every file of the language at the commit, at both versions. Files of other
  languages, and files over 5 MB, stay behind. The labelled files alone, which are enough for Opengrep, would show Joern as worse than it is.
- The benchmark cases are scanned with the code around them (OWASP's helpers), in the layout of the project they come from.
- **A hit is what it is for Opengrep.** In Java any step of a finding's flow may be in a labelled function (IRIS's rule), in Python only the line that is
  reported (PySASTBench's rule), which for Joern is the dangerous call. So the numbers can be set against Opengrep's and, as roughly as
  before, the papers'. In Python the fix is often where the data comes in, though, and a flow from there into another file is then a miss. The columns "any step of a
  flow" count these, for both tools. They are for reading next to the others, not next to a paper: a wider rule finds more by itself.
- The fixed version counts the other way by the same rule, in every row. It is scanned only where Joern hit the vulnerable version; elsewhere it counts as not
  flagged by Joern, which the text below the table counts.
- The sample is 20 CVEs of `cve-java` and of `cve-python` and 10 of each fresh set: the first by a hash of their ids. It was fixed before any scan with the rules it measures.
  With so few, read the interval, not the share. It has no thresholds.
- "both" scores the findings of the two together, as a scan reports them. It can't find less than Opengrep alone, so what to look at is what the false positives cost.
- A version that Joern has no report for (out of time, out of memory, failed, larger than an upload may be) counts as nothing found, and so does a report that the worker would refuse. A project that can't be fetched is in none of the rows.
- All three rows are over the same CVEs, those that Joern was run on.

The thresholds of both tools together are named `<corpus>+joern` and apply only to runs with Joern, for a data set of CVEs only when at most one in
twenty of its versions is missing. The flows through two files (`warden-interfile`) are among them.

At night the scans are split over 8 jobs (`-flow-shard 1/8` …) and scored in one more. They are made again only when the engine, its rules, its limits or the CVEs changed.

### Benchmark cases with Joern

<!-- joern-results:begin (written by warden-bench -update) -->
2026-12-31, Joern 4.0.708, image sha256:20cd24eb03cd, `java @/opt/warden/flow.args 780 /src /out/result.sarif`

| Corpus | Tools | TP | FN | FP | TN | Recall | FPR | Precision | Youden |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|
| owasp-java | Opengrep | 651 | 59 | 153 | 513 | 92% | 23% | 81% | 69% |
| owasp-java | Joern | 183 | 527 | 136 | 530 | 26% | 20% | 57% | 5% |
| owasp-java | both | 654 | 56 | 219 | 447 | 92% | 33% | 75% | 59% |
| owasp-python | Opengrep | 212 | 240 | 181 | 597 | 47% | 23% | 54% | 24% |
| owasp-python | Joern | 158 | 294 | 116 | 662 | 35% | 15% | 58% | 20% |
| owasp-python | both | 254 | 198 | 237 | 541 | 56% | 30% | 52% | 26% |
| warden-interfile/java | Opengrep | 1 | 1 | 1 | 1 | 50% | 50% | 50% | 0% |
| warden-interfile/java | Joern | 2 | 0 | 0 | 2 | 100% | 0% | 100% | 100% |
| warden-interfile/java | both | 2 | 0 | 1 | 1 | 100% | 50% | 67% | 50% |
| warden-interfile/kotlin | Opengrep | 0 | 2 | 0 | 2 | 0% | 0% | - | 0% |
| warden-interfile/kotlin | Joern | 2 | 0 | 0 | 2 | 100% | 0% | 100% | 100% |
| warden-interfile/kotlin | both | 2 | 0 | 0 | 2 | 100% | 0% | 100% | 100% |
| warden-interfile/python | Opengrep | 2 | 0 | 2 | 0 | 100% | 100% | 50% | 0% |
| warden-interfile/python | Joern | 2 | 0 | 0 | 2 | 100% | 0% | 100% | 100% |
| warden-interfile/python | both | 2 | 0 | 2 | 0 | 100% | 100% | 50% | 0% |
| warden/java | Opengrep | 11 | 2 | 0 | 14 | 85% | 0% | 100% | 85% |
| warden/java | Joern | 10 | 3 | 0 | 14 | 77% | 0% | 100% | 77% |
| warden/java | both | 11 | 2 | 0 | 14 | 85% | 0% | 100% | 85% |
| warden/kotlin | Opengrep | 16 | 5 | 0 | 21 | 76% | 0% | 100% | 76% |
| warden/kotlin | Joern | 14 | 7 | 1 | 20 | 67% | 5% | 93% | 62% |
| warden/kotlin | both | 17 | 4 | 1 | 20 | 81% | 5% | 94% | 76% |
| warden/python | Opengrep | 21 | 1 | 8 | 15 | 96% | 35% | 72% | 61% |
| warden/python | Joern | 17 | 5 | 1 | 22 | 77% | 4% | 94% | 73% |
| warden/python | both | 21 | 1 | 9 | 14 | 96% | 39% | 70% | 56% |

| Joern on | Versions scanned | Finished | Incomplete | Out of time | Out of memory | Failed | Too large | Files in the graph | Median | 90% within | Longest | Memory, median | Findings | High or above | per 10,000 lines |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| owasp-java | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 100% | 52 s | 52 s | 52 s | 1.5 GB | 319 | 304 | 22.2 |
| owasp-python | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 100% | 25 s | 25 s | 25 s | 1.2 GB | 274 | 148 | 34.9 |
| warden/java | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 100% | 4 s | 4 s | 4 s | 0.4 GB | 15 | 12 | 380.7 |
| warden/kotlin | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 100% | 7 s | 7 s | 7 s | 0.4 GB | 17 | 0 | 353.4 |
| warden/python | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 100% | 3 s | 3 s | 3 s | 0.2 GB | 20 | 15 | 428.3 |
<!-- joern-results:end -->

### Real CVEs with Joern

**On this sample Joern isn't worth its cost as a default.** Over all 59 CVEs, Opengrep finds 25 and both together 26: Joern
adds one, in Python, and 3 more fixed versions are still flagged (14 instead of 11). It adds none of the 2 sampled CVEs that
Opengrep misses because the data crosses files. 25 of its 67 scans were incomplete: large projects need more time or
memory than a scan has. The sample is small, so a gain of a few points can't be ruled out. This is why Joern is optional and off by
default. The sample's size was set after a trial of eight scans with placeholder rules, before any result with the real ones.

<!-- cve-joern-results:begin (written by warden-bench -update) -->
2026-12-31, Joern 4.0.708, image sha256:20cd24eb03cd, `java @/opt/warden/flow.args 780 /src /out/result.sarif`

| Data set | Tools | CVEs | Found | Found, High or above | Fixed versions | Still flagged | Recall (95% interval) | FPR | Precision | Found, any step of a flow | Still flagged, any step |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| cve-java | Opengrep | 19 | 7 | 5 | 18 | 3 | 37% (19–59%) | 17% | 70% | 7 | 3 |
| cve-java | Joern | 19 | 5 | 5 | 18 | 3 | 26% (12–49%) | 17% | 62% | 5 | 3 |
| cve-java | both | 19 | 7 | 5 | 18 | 5 | 37% (19–59%) | 28% | 58% | 7 | 5 |
| cve-python | Opengrep | 20 | 15 | 6 | 20 | 7 | 75% (53–89%) | 35% | 68% | 15 | 7 |
| cve-python | Joern | 20 | 2 | 2 | 20 | 2 | 10% (3–30%) | 10% | 50% | 2 | 2 |
| cve-python | both | 20 | 15 | 6 | 20 | 7 | 75% (53–89%) | 35% | 68% | 15 | 7 |
| fresh-java | Opengrep | 10 | 2 | 1 | 10 | 1 | 20% (6–51%) | 10% | 67% | 2 | 1 |
| fresh-java | Joern | 10 | 0 | 0 | 10 | 0 | 0% (0–28%) | 0% | - | 0 | 0 |
| fresh-java | both | 10 | 2 | 1 | 10 | 1 | 20% (6–51%) | 10% | 67% | 2 | 1 |
| fresh-python | Opengrep | 10 | 1 | 0 | 10 | 0 | 10% (2–40%) | 0% | 100% | 1 | 0 |
| fresh-python | Joern | 10 | 1 | 1 | 10 | 1 | 10% (2–40%) | 10% | 50% | 2 | 2 |
| fresh-python | both | 10 | 2 | 1 | 10 | 1 | 20% (6–51%) | 10% | 67% | 3 | 2 |

| Joern on | Versions scanned | Finished | Incomplete | Out of time | Out of memory | Failed | Too large | Files in the graph | Median | 90% within | Longest | Memory, median | Findings | High or above | per 10,000 lines |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| cve-java | 23 | 13 | 9 | 0 | 0 | 0 | 1 | 42% | 74 s | 649 s | 691 s | 1.5 GB | 276 | 178 | 0.3 |
| cve-python | 22 | 11 | 11 | 0 | 0 | 0 | 0 | 41% | 103 s | 658 s | 672 s | 2.0 GB | 105 | 98 | 0.1 |
| fresh-java | 10 | 8 | 2 | 0 | 0 | 0 | 0 | 72% | 195 s | 305 s | 677 s | 2.4 GB | 62 | 46 | 0.1 |
| fresh-python | 12 | 9 | 3 | 0 | 0 | 0 | 0 | 52% | 23 s | 161 s | 653 s | 1.2 GB | 30 | 19 | 0.2 |

cve-java: 19 of 113 CVEs, a random sample. Only Joern finds 0, 0 of them as High or above. By why Opengrep misses them: `source-sink` 0 of 2, `library` 0 of 1, `weak-check` 0 of 3, `logic` 0 of 3, `template` 0 of 1, `label` 0 of 2. 1 vulnerable versions have no report from Joern and count as missed by it. In 1 a labelled file isn't in Joern's graph. 13 fixed versions weren't scanned, because Joern doesn't hit the vulnerable one; they count as not flagged by it.

cve-python: 20 of 108 CVEs, a random sample. Only Joern finds 0, 0 of them as High or above. By why Opengrep misses them: `cross-file` 0 of 2, `source-sink` 0 of 1, `library` 0 of 1, `cwe` 0 of 1. In 1 a labelled file isn't in Joern's graph. 17 fixed versions weren't scanned, because Joern doesn't hit the vulnerable one; they count as not flagged by it.

fresh-java: 10 of 60 CVEs, a random sample. Only Joern finds 0, 0 of them as High or above. In 1 a labelled file isn't in Joern's graph. 10 fixed versions weren't scanned, because Joern doesn't hit the vulnerable one; they count as not flagged by it.

fresh-python: 10 of 60 CVEs, a random sample. Only Joern finds 1, 1 of them as High or above. 8 fixed versions weren't scanned, because Joern doesn't hit the vulnerable one; they count as not flagged by it.
<!-- cve-joern-results:end -->

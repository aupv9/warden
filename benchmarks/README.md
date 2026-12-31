# Detection benchmark

Measures what Warden's Opengrep scan finds and what it flags wrongly, on code whose answers are
known. CI runs it on every pull request (job `bench`) and fails when a result is worse than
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
scripts/bench.sh cve                                        # both CVE data sets, about 10 minutes
scripts/bench.sh cve -corpus cve-java -cve CVE-2018-17297   # some CVEs; no thresholds
scripts/bench.sh cve -corpus cve-java -whole-projects       # also every file of each project: hours
scripts/bench.sh realworld                                  # the projects with labelled findings
```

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
2026-12-31, Opengrep 1.30.2, rules 692f0b87b5763807ffc232b7398c8af3010096f3d80ffc912ef997a8d62e1e73 in 33 files, `python3 -I -c <opengrep_driver.py> 1320 opengrep scan --config /data/rules --disable-nosem --x-ignore-semgrepignore-files --no-git-ignore --max-target-bytes 5000000 --taint-intrafile --dataflow-traces --timeout 10 --timeout-threshold 20 -j 2 --sarif --output /out/result.sarif /src`

Opengrep reported no timeouts or errors.

| Corpus | TP | FN | FP | TN | Recall | FPR | Precision | Youden | Youden, mean of classes |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| owasp-java | 651 | 59 | 153 | 513 | 92% | 23% | 81% | 69% | 68% |
| owasp-python | 193 | 259 | 133 | 645 | 43% | 17% | 59% | 26% | 25% |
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
| owasp-python | pathtraver | 17 | 48 | 12 | 91 | 26% | 12% | 59% | 14% |
| owasp-python | redirect | 9 | 4 | 3 | 18 | 69% | 14% | 75% | 55% |
| owasp-python | securecookie | 24 | 0 | 15 | 0 | 100% | 100% | 62% | 0% |
| owasp-python | sqli | 5 | 0 | 0 | 11 | 100% | 0% | 100% | 100% |
| owasp-python | trustbound | 0 | 18 | 0 | 19 | 0% | 0% | - | 0% |
| owasp-python | weakrand | 0 | 99 | 0 | 227 | 0% | 0% | - | 0% |
| owasp-python | xpathi | 18 | 33 | 15 | 120 | 35% | 11% | 54% | 24% |
| owasp-python | xss | 0 | 31 | 16 | 42 | 0% | 28% | 0% | -28% |
| owasp-python | xxe | 8 | 0 | 20 | 0 | 100% | 100% | 29% | 0% |
<!-- results:end -->

## Real CVEs

`scripts/bench.sh cve` scans code that had a published vulnerability and asks whether a finding of the
right class is at the function that the fix changed. The data sets are other people's:

| Set | Data set | CVEs | Used by | Licence |
|---|---|--:|---|---|
| `cve-java` | [CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java) | 120 | [IRIS](https://arxiv.org/html/2405.17238v3) | MIT |
| `cve-python` | [PySASTBench](https://github.com/Victor725/PySASTBench) | 108 | [PyFlow](https://arxiv.org/html/2608.07026) | none in the repository; its archive on Zenodo is CC BY 4.0 |

Nothing of them is in this repository. `scripts/bench.sh` fetches them at the commits in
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
2026-12-31, Opengrep 1.30.2, rules 692f0b87b5763807ffc232b7398c8af3010096f3d80ffc912ef997a8d62e1e73 in 33 files, `python3 -I -c <opengrep_driver.py> 1320 opengrep scan --config /data/rules --disable-nosem --x-ignore-semgrepignore-files --no-git-ignore --max-target-bytes 5000000 --taint-intrafile --dataflow-traces --timeout 10 --timeout-threshold 20 -j 2 --sarif --output /out/result.sarif /src`

Opengrep reported: cve-python: Shorter analysis ×2. **Some findings were lost to timeouts or errors of this run: the recall is a lower bound.**

| Data set | CWE | CVEs | Found | Found, High or above | Right function, any CWE | Fixed versions | Still flagged | Recall | Precision |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|
| cve-java | 22 | 53 | 11 | 11 | 11 | 50 | 3 | 21% | 79% |
| cve-java | 78 | 13 | 1 | 0 | 2 | 13 | 0 | 8% | 100% |
| cve-java | 79 | 29 | 1 | 1 | 2 | 28 | 1 | 3% | 50% |
| cve-java | 94 | 18 | 3 | 0 | 4 | 16 | 3 | 17% | 50% |
| cve-java | all | 113 | 16 | 12 | 19 | 107 | 7 | 14% | 70% |
| cve-python | 22 | 29 | 11 | 11 | 12 | 28 | 0 | 38% | 100% |
| cve-python | 77 | 8 | 8 | 0 | 8 | 6 | 5 | 100% | 62% |
| cve-python | 78 | 9 | 7 | 1 | 8 | 9 | 4 | 78% | 64% |
| cve-python | 79 | 22 | 6 | 1 | 6 | 22 | 4 | 27% | 60% |
| cve-python | 89 | 10 | 1 | 0 | 2 | 9 | 1 | 10% | 50% |
| cve-python | 94 | 20 | 13 | 2 | 19 | 19 | 3 | 65% | 81% |
| cve-python | 502 | 10 | 7 | 0 | 8 | 7 | 5 | 70% | 58% |
| cve-python | all | 108 | 53 | 15 | 63 | 100 | 22 | 49% | 71% |

cve-java: 120 CVEs, 7 left out (the data set labels no function: 5; the vulnerable version has none of the labelled files: 2). 6 of the scored ones have no fixed version.
In 3 the vulnerable version has none of the labelled functions, so no finding can count.

cve-python: 108 CVEs, 0 left out. 8 of the scored ones have no fixed version.
6 have a label that names no function as written; it was matched by its last part, and 2 of them were found.

| Why a CVE is missed | cve-java | cve-python |
|---|--:|--:|
| Opengrep gave up on a rule or a part of a labelled file | 0 | 0 |
| `cross-file`: the input and the dangerous call are in different files of the project | 18 | 15 |
| `source-sink`: both are in one file, and the rules don't know the source or the call | 11 | 20 |
| `library`: the input is an argument of the library's own public API, so no source is in the project | 7 | 9 |
| `weak-check`: there is a check or an escape, and the flaw is in it | 36 | 1 |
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
Not measured yet.
<!-- realworld-results:end -->

### Projects the rules weren't tuned on, 2026-12-31

The labelled projects above are the ones whose wrong findings the rules were changed for, so their
precision says little about the next project. 16 others (apollo, Sentinel, thunderbird-android, Radarr,
duplicati, koel, firefly-iii, gogs, caddy, uptime-kuma, umami, hedgedoc, netbox, wagtail, forem, redmine)
were chosen before any result and scanned with the rules before and after that change. Findings of High or
above in application code (no tests, no vendored files):

| | Before | After |
|---|--:|--:|
| Findings | 426 | 49 |
| Right | 6 | 5 |
| Unsure | 5 | 5 |
| Wrong | 131 | 39 |
| `check-unscoped-find`, of which only a sample of 30 was read: none clearly right | 284 | 0 |

No flaw was lost: the sixth right finding was a second rule at the same line. So about one High finding in
nine is right on such projects, at about three per project. An AI agent read the findings, without a second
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

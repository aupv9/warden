# Flow rules

Rules for the `joern` scanner: data that goes from a request to a dangerous call through other functions and files.
One file per language (`java.json`, `kotlin.json`, `python.json`), its tests in `tests/<language>/`. The rule `sql-injection`
of `python.json` is reported as `wdn.flow.python.sql-injection`. Opengrep's rules (`rules/pack`) remain the place for
everything that can be seen in one file.

The files are part of the scanner's image. An upload can't add or change them.

## How a rule works

The engine (`scanners/joern`) turns the whole project into a graph and searches, for every rule, backwards from the dangerous
arguments (**sinks**) to request data (**sources**). A way ends where

- a **sanitizer** made a new, harmless value (`int(x)`, `shlex.quote(x)`),
- a **guard** checked the value, and the code depends on the outcome (`if x not in ALLOWED: raise …`), or
- a call that isn't in the upload doesn't hand the value on (**flows**).

```json
{
  "language": "python",
  "sources": [
    {"kind": "field", "code": "request\\.(args|form)"}
  ],
  "sanitizers": [
    {"kind": "call", "name": "int|float"}
  ],
  "guards": [
    {"kind": "call", "name": "<operator>\\.(in|notIn)", "args": [1]}
  ],
  "exits": "abort|<operator>\\.raise",
  "flows": [
    {"name": "append", "flows": ["*->0"]}
  ],
  "rules": [
    {
      "id": "sql-injection",
      "message": "What is wrong, what a caller can do with it, and how to fix it.",
      "level": "error",
      "security_severity": "9.3",
      "confidence": "HIGH",
      "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"],
      "references": ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
      "sinks": [
        {"kind": "call", "name": "execute", "args": [1, "sql"]}
      ]
    }
  ]
}
```

An unknown key, a bad regular expression or a matcher that would match everything is an error, not a warning: a typo must not
switch a rule off.

## Matchers

Every regular expression must match the **whole** text. Source text may span lines: start with `(?s)` when `.` should cross them.
All conditions of a matcher hold together; write a second matcher for "or". Each needs at least one positive condition.

| Key | Matches |
|---|---|
| `kind` | `call`; `param` (a parameter); `field` (an access such as `request.args`); `return` (what a method returns). Sources: call, param, field. Sinks: call, return. Sanitizers and guards: call |
| `name`, `not_name` | the name of the called method, the parameter or the field |
| `method`, `not_method` | the full name: the called method's, or that of the parameter's method. Not for `field` |
| `code`, `not_code` | the source text. For a parameter: with its annotation and default (`q: str = Query(None)`) |
| `type`, `not_type` | the full type name: the parameter's, or the receiver's of a call or field access |
| `args` | sinks: the arguments that must not hold request data; guards: the ones they check. Positions (`0` is the receiver) and keywords: `[1, "sql"]`. Name both, a call can use either |
| `where`, `not_where` | the source text of other arguments: `{"shell": "True"}` |
| `method_annotation`, `class_annotation`, `annotation` (each with `not_`) | names of annotations; Python: the text of a decorator. `{name}` in `method_annotation` is the parameter's name |
| `base`, `not_base` | a base class of the enclosing class: `self.path` is request data only in a request handler |
| `beside` | `param`: the name of another parameter of the same method |
| `arg_code`, `not_arg_code` | sinks: the source text of the dangerous argument |
| `without` | sinks: only if no call with this source text is in the same class (Python: file) |
| `guards` | sinks: guards for this sink only |
| `after` | guards: something that the checked value was computed from, such as `.*realpath\(.*`. For checks that are worth nothing on the raw value |
| `note` | a comment. JSON has no others, so use it |

Operators are calls, too: `<operator>.addition`, `<operator>.indexAccess` (`a[b]`), `<operator>.in`, `<operator>.notIn`,
`<operator>.equals`, `<operator>.logicalNot`, `<operator>.fieldAccess`, `<operator>.formatString`, `<operator>.raise`.

## The other keys of a rule

| Key | Meaning |
|---|---|
| `level`, `security_severity`, `confidence` | give the severity, as for Opengrep's rules. `error` needs a source an attacker controls and mostly right findings on real projects |
| `sources`, `sanitizers`, `guards`, `flows` | in addition to the language's |
| `shared_sources` | `false`: only the rule's own sources |
| `safe_prefix` | a regular expression for all the text before a value, other values written as `{}`. A value behind `https://api.example.com/users/` can't choose the host any more |

For the whole language: `exits` (names of calls that end the function), `safe_types` (types that can't carry an attack. For
Python only parameters count, and `python.json` doesn't use it: `limit=10` makes a parameter an integer for Joern, whatever callers pass).

**`flows`** say what a call outside the upload does with its arguments: `"1->-1"` from the first argument to the result,
`"*->0"` from all of them to the receiver. The first entry whose `method` or `name` matches counts. Without one, everything goes to the
result and into the receiver. An argument always keeps its own value. `[]` says that nothing comes out.

## Which check counts

- A sanitizer for one weakness isn't one for another. Put it into the rule: `shlex.quote` doesn't help against SQL injection. Only
  what makes a value harmless everywhere (a number, a hash) belongs to the language.
- A guard counts for the variable it checks, for what that was computed from, and for a helper of the upload that does the check
  and raises or returns the outcome. The engine doesn't look at which outcome is the good one, so don't make a guard of something people
  also use as a block list (`x in ("", None)`).
- A check that is easy to get wrong must be narrow. `startswith(base)` on a path that still has its `..` is no check: use `after`.

## Writing a rule

1. Write the test first (below), with the flaw in one file and the request in another.
2. Take over the message, the CWE and the severity of the Opengrep rule for the same weakness, so that both make one issue.
3. Run `scripts/flow-test.sh python`; `CASE=<regex>` runs single cases.
4. Scan real projects and read **every** finding. Most wrong ones come from a value that only chose something: the key of a
   lookup, the id of a record. That is a sanitizer (`get_object_or_404`), not a reason for a lower severity.

## Tests

`tests/<language>/<case>/` is a small project. File names end in `.txt` (the runner removes it), so that no scanner or build
takes them for Warden's own code. A line that must be reported ends in a comment with the rule's name; every other finding fails:

```python
    cursor.execute(sql)  # flow: sql-injection
```

Every rule needs a flow over two or more files, the same flow with the correct check, and a near miss: a wrong check that must
still be reported, or harmless code that looks alike. A case also fails when a file isn't analyzed completely. Don't put anything
that looks like a secret into a test.

## What isn't followed in Python

What a constructor stores in `self.x` is followed into the other methods of the class. All objects of a class count as one there.
Not followed:

- `**kwargs`, names bound by `match`, `functools.partial`, a module's variable that another function sets, a value after `yield`.
- Handlers that nothing in the code marks as such: no decorator, no `request` parameter, no known base class. Connexion, for example,
  binds them in `openapi.yaml`.
- A call on a value of unknown type, when several methods of the upload have that name, or when it is a common name (`get`, `save`,
  `read`).
- A method of a base class, called through `super()`, or as the constructor of a subclass that has none of its own; and a method that
  only subclasses define, called by the base class as `self.hook(x)`.
- Request data that was stored and is read again later: a record from the database isn't request data.
- Files in a syntax newer than the parser's: `except*`, `type X = …`, template strings. They are reported as not analyzed, never as
  clean.

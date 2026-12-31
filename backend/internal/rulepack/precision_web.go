package rulepack

// doubtedWeb: rules for JavaScript, TypeScript, Python, Ruby, HTML, YAML and
// generic files (see doubtedRules). The counts are findings in mature
// projects that were read and judged one by one, without the unsure ones;
// each is listed with its reason in benchmarks/realworld/labels-web.json.
var doubtedWeb = map[string]string{
	// High and above before
	"javascript.browser.security.wildcard-postmessage-configuration":       "1 of 14 right: discourse, ghost, gitea, ktor-samples, mastodon, outline; embeds and previews that send their height or a ready signal to any parent",
	"javascript.express.security.injection.raw-html-format":                "0 of 16 right: ghost, outline; every value is escaped by a function that the rule doesn't know",
	"javascript.express.security.injection.tainted-sql-string":             "0 of 3 right: discourse, phpmyadmin; messages for people that contain a word of SQL",
	"python.flask.security.audit.directly-returned-format-string":          "0 of 2 right: healthchecks, searxng; helpers that return a string to their caller, not a response",
	"python.lang.security.audit.dangerous-subprocess-use-tainted-env-args": "0 of 4 right: monica, redash; a developer's script that runs its own arguments",
	"ruby.lang.security.dangerous-exec":                                    "0 of 28 right: discourse, mastodon; any method argument counts as user input, and an argument list without a shell counts as a command",
	"ruby.lang.security.ruby-eval":                                         "0 of 2 right: discourse; the eval method of a Redis script",
	"ruby.lang.security.ssl-mode-no-verify":                                "0 of 6 right: discourse, mastodon; an administrator's setting, or a comparison with the constant that refuses it",
	"ruby.rails.security.audit.avoid-tainted-file-access":                  "0 of 10 right: discourse, lobsters; upload temporary files and checked names",
	"ruby.rails.security.audit.xss.avoid-link-to":                          "0 of 2 right, 1 unsure: lobsters, mastodon; addresses made by route helpers",
	"ruby.rails.security.brakeman.check-http-verb-confusion":               "0 of 1 right: discourse; the rule fires on every if/else on request.get?, whatever the branches do",
	"ruby.rails.security.brakeman.check-regex-dos":                         "0 of 1 right: discourse; any lookup in a constant, such as a setting, counts as user input",
	"ruby.rails.security.brakeman.check-render-local-file-include":         "0 of 2 right: discourse, mastodon; the name is cleaned, or comes from the program",
	"ruby.rails.security.brakeman.check-send-file":                         "0 of 10 right: discourse, lobsters; paths limited by the route, checked, or made by the server",
	"ruby.rails.security.brakeman.check-unsafe-reflection-methods":         "0 of 9 right: discourse, mastodon; tap with a block, no method name from the request",
	"ruby.rails.security.brakeman.check-unscoped-find":                     "0 of 264 right, 2 unsure: discourse, lobsters, mastodon; the rule can't see the permission check before or after the lookup",
	"ruby.rails.security.injection.raw-html-format":                        "0 of 15 right: discourse; escaped values and values made by the server",
	"ruby.rails.security.injection.tainted-sql-string":                     "0 of 13 right: discourse; placeholders, numbers, quoted values and hash conditions (wdn.ruby.sql-injection covers the real case)",
	"ruby.rails.security.injection.tainted-url-host":                       "0 of 1 right: lobsters; any URL text with request data counts, whether or not it is ever requested",
	"typescript.react.security.audit.react-unsanitized-method":             "1 of 6 right: discourse, gitea, phpmyadmin; fixed icons, sanitized HTML and HTML of the own server",
	"yaml.github-actions.security.run-shell-injection":                     "0 of 2 right: redash; both are workflow_dispatch inputs, which only people with write access can give; wdn.yaml.github-actions-script-injection keeps text from anybody at high",

	// Medium before
	"python.django.security.django-no-csrf-token":                            "0 of 17 right, 1 unsure: bitwarden, miniflux, petclinic, redash, shiro; templates of other frameworks, whose token the rule doesn't know",
	"python.jinja2.security.audit.missing-autoescape-disabled":               "0 of 2 right: mealie, searxng; a test file of the project's own rules, and a help page that ships with the application",
	"python.lang.security.audit.logging.python-logger-credential-disclosure": "0 of 2 right: redash, searxng; a token that was just refused, and a value that can only be \"public\"",
	"python.lang.security.insecure-hash-algorithm-md5":                       "0 of 2 right: searxng; names that another service makes with MD5 (wdn.python.weak-password-hash covers passwords)",
	"python.lang.security.insecure-hash-algorithm-sha1":                      "0 of 3 right: healthchecks, redash; identifiers of jobs, checks and rate limits",
	"ruby.lang.security.weak-hashes-md5":                                     "0 of 3 right: lobsters, mastodon; cache keys and avatar addresses",
	"ruby.rails.security.audit.avoid-session-manipulation":                   "0 of 5 right: lobsters, mastodon; the session key is fixed, only the value varies",
	"ruby.rails.security.audit.avoid-tainted-http-request":                   "0 of 2 right: lobsters; the path counts, not the host",
	"ruby.rails.security.audit.xss.avoid-redirect":                           "0 of 49 right: lobsters, mastodon; route helpers and records count as addresses from the request",
	"ruby.rails.security.brakeman.check-reverse-tabnabbing":                  "0 of 1 right: lobsters; a link within the site; current browsers treat target=_blank as noopener",
	"typescript.react.security.audit.react-dangerouslysetinnerhtml":          "0 of 11 right: outline, redash; HTML that the server renders from a fixed set of elements, and the repository's own Markdown",
}

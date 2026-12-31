package rulepack

// doubtedBackend: rules for Java, Kotlin, Scala, C#, PHP, Go and the other
// compiled languages (see doubtedRules). The findings behind each entry, one by
// one with a reason, are in benchmarks/realworld/labels-backend.json.
var doubtedBackend = map[string]string{
	// High findings
	"csharp.lang.security.sqli.csharp-sqli":                                    "0 of 8 right: jellyfin, bitwarden server, OrchardCore (helpers that get constants, a quoted database name, an SQL builder); also 61 of 61 wrong in WebGoat.NET, all of them constant table names",
	"go.lang.security.filepath-clean-misuse":                                   "0 of 4 right: gitea, filebrowser (the path is compared or signed, or got its leading slash first)",
	"java.spring.security.audit.spring-actuator-fully-enabled-yaml":            "0 of 2 right: halo (the application's access rules cover the endpoints, which this file doesn't show)",
	"php.lang.security.assert-use":                                             "0 of 2 right: phpmyadmin (assert($x instanceof Y); PHP 8 evaluates no strings)",
	"php.lang.security.injection.tainted-sql-string":                           "0 of 30 right: phpmyadmin (a SQL console; most values are quoted by its own functions, which the rule doesn't know). wdn.php.sql-injection follows the statement to the call that runs it",
	"php.laravel.security.laravel-unsafe-validator":                            "0 of 2 right: monica (the ignored id is the signed-in user's own)",
	"problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification": "0 of 3 right: gitea, memos, miniflux (an operator's setting or a loopback address). wdn.go.tls-certificate-validation-disabled leaves those two out",

	// Medium findings
	"csharp.dotnet.security.audit.mass-assignment":                 "0 of 8 right: bitwarden server, OrchardCore (a model that only fills a form)",
	"csharp.dotnet.security.audit.missing-or-broken-authorization": "0 of 206 right, 2 unsure: bitwarden server, OrchardCore (it doesn't recognise a named policy, an attribute or a check in the action, or a webhook's key)",
	"go.lang.security.audit.crypto.math-random-used":               "0 of 4 right: gitea, memos (jitter, pictures, a generator seeded from crypto/rand)",
	"go.lang.security.audit.crypto.missing-ssl-minversion":         "0 of 19 right: gitea, memos, miniflux (TLS 1.2 is Go's own minimum since 1.18 and 1.22)",
	"go.lang.security.audit.crypto.use-of-md5":                     "0 of 11 right, 1 unsure: gitea, miniflux, filebrowser (checksums that a protocol or format asks for)",
	"go.lang.security.audit.crypto.use-of-sha1":                    "0 of 18 right: gitea, filebrowser (checksums that a protocol or format asks for)",
	"go.lang.security.audit.net.formatted-template-string":         "0 of 15 right: gitea, miniflux (escaped values, numbers, constants)",
	"go.lang.security.injection.open-redirect":                     "0 of 3 right: gitea (the target starts with the server's own address)",
	"java.android.security.exported_activity":                      "0 of 5 right, 1 unsure: bitwarden android, ktor samples (launchers and link handlers have to be exported)",
	"kotlin.lang.security.ecb-cipher":                              "0 of 2 right: bitwarden android (RSA/ECB/PKCS1Padding: the name of RSA without a mode, not ECB)",
}

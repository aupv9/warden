package dast

import "time"

// The egress proxy (cmd/warden-egress) runs in its own sandbox, one per scan,
// and is driven over its stdin and stdout with one JSON message per line, the
// same for the docker and the kubernetes backend:
//
//	worker → proxy   Command: policy (first, once), ping (every PingEvery), stop
//	proxy → worker   Event: ready, auth, halted, report (last, after stop or halted)
//
// Nothing secret is in an argument, an environment variable or a Pod spec. The
// proxy forwards nothing before the policy, and stops when its stdin closes or
// no ping came for PingTimeout: a dead worker or a cut connection ends the
// traffic without anyone's help.

const (
	EgressPort = 3128
	PingEvery  = 3 * time.Second
	// PingTimeout plus a worker's poll of the kill switch stays under the ten
	// seconds the README promises.
	PingTimeout = 8 * time.Second
	// MaxMessage bounds one line in either direction.
	MaxMessage = 32 << 20
)

const (
	CmdPolicy = "policy"
	CmdPing   = "ping"
	CmdStop   = "stop"
)

type Command struct {
	Type   string        `json:"type"`
	Policy *EgressPolicy `json:"policy,omitempty"`
}

const (
	EventReady  = "ready"
	EventAuth   = "auth"
	EventHalted = "halted" // forwards nothing any more; Reason is a Cut* or Err* code
	EventReport = "report"
	EventError  = "error" // the policy was refused; Reason says why, without secrets
)

type Event struct {
	Type string `json:"type"`
	// CAPEM is the scan's own CA (ready): its key never leaves the proxy.
	CAPEM  string        `json:"ca_pem,omitempty"`
	Actor  string        `json:"actor,omitempty"`
	State  AuthState     `json:"state,omitempty"`
	Reason string        `json:"reason,omitempty"`
	Report *EgressReport `json:"report,omitempty"`
}

// EgressPolicy is everything the proxy enforces.
type EgressPolicy struct {
	ScanID      string        `json:"scan_id"`
	Origin      Origin        `json:"origin"`
	Scope       Scope         `json:"scope"`
	Address     AddressPolicy `json:"address"`
	InsecureTLS bool          `json:"insecure_tls"`
	// Resolvers are DNS servers (ip:port); empty is the container's own.
	// gVisor can't use Docker's embedded DNS on a user-defined network.
	Resolvers      []string  `json:"resolvers"`
	MaxRPS         int       `json:"max_rps"`
	MaxConnections int       `json:"max_connections"`
	MaxRequests    int       `json:"max_requests"`
	Deadline       time.Time `json:"deadline"`
	// Clients are who may use the proxy; each scanner has its own token.
	Clients   []EgressClient `json:"clients"`
	Actors    []EgressActor  `json:"actors"`
	AuthCheck *AuthCheck     `json:"auth_check"`
	// Templates of the described API, for Template.
	Templates []string `json:"templates"`
}

// EgressClient authenticates with Proxy-Authorization: Basic, user Name or
// "Name+actor", password Token. Requests carry the credential of the actor
// named, else of Actor; none when that is "". A client may name an actor only
// with AnyActor (the scenario runner, which also may use "Name+anonymous").
type EgressClient struct {
	Name     string `json:"name"`
	Token    string `json:"token"`
	Actor    string `json:"actor"`
	AnyActor bool   `json:"any_actor"`
}

// Anonymous names no actor.
const Anonymous = "anonymous"

// Credential kinds (dast_credential.kind).
const (
	CredHeader = "header"
	CredBearer = "bearer"
	CredBasic  = "basic"
	CredCookie = "cookie"
	CredOAuth2 = "oauth2_client_credentials"
	CredLogin  = "login"
)

var CredentialKinds = []string{CredHeader, CredBearer, CredBasic, CredCookie, CredOAuth2, CredLogin}

// EgressActor is one identity. The proxy signs in by itself and adds the
// result to requests, so scanners see neither the credential nor the session:
// Set-Cookie of a session cookie, and any echo of a secret, is taken out of
// responses.
type EgressActor struct {
	Name   string           `json:"name"`
	Kind   string           `json:"kind"`
	Config CredentialConfig `json:"config"`
	Secret CredentialSecret `json:"secret"`
}

// CredentialConfig is the part that isn't secret (dast_credential.config).
// Every URL is a path on the target: a credential goes nowhere else.
type CredentialConfig struct {
	HeaderName string `json:"header_name,omitempty"` // header
	CookieName string `json:"cookie_name,omitempty"` // cookie
	TokenPath  string `json:"token_path,omitempty"`  // oauth2: the token endpoint
	Scope      string `json:"scope,omitempty"`       // oauth2
	Login      *Login `json:"login,omitempty"`       // login
}

// Login is one request that signs in. Fields may hold the placeholders
// {username}, {password} and {totp}, each as a whole value.
type Login struct {
	Path   string            `json:"path"`
	Format string            `json:"format"` // form or json
	Fields map[string]string `json:"fields"`
	// CSRF: first GET Path of the page and copy the value of the input (or
	// cookie) named Field into the login request's field of that name.
	CSRFPath  string `json:"csrf_path,omitempty"`
	CSRFField string `json:"csrf_field,omitempty"`
	// TokenPointer is the JSON pointer of a bearer token in the answer; empty
	// when the session is a cookie.
	TokenPointer string `json:"token_pointer,omitempty"`
}

// CredentialSecret is sealed as one JSON value (dast_credential.secret_enc).
type CredentialSecret struct {
	Value        string `json:"value,omitempty"` // header, bearer or cookie value
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	TOTPSecret   string `json:"totp_secret,omitempty"` // base32
}

func (CredentialSecret) String() string   { return "****" }
func (CredentialSecret) GoString() string { return "****" }

type AuthState string

const (
	AuthNone   AuthState = "none" // no credential
	AuthOK     AuthState = "ok"
	AuthFailed AuthState = "failed" // never signed in
	AuthLost   AuthState = "lost"   // signed out, and signing in again failed
)

// EgressReport is what the proxy saw: the evidence for coverage and auto-fix,
// independent of what the scanners claim.
type EgressReport struct {
	Requests int64 `json:"requests"`
	// Blocked counts refused requests by reason (Block*).
	Blocked   map[string]int64     `json:"blocked"`
	Halted    string               `json:"halted"` // Cut* or Err* code, "" when it ran to the end
	Endpoints []Endpoint           `json:"endpoints"`
	Dropped   int64                `json:"dropped"` // endpoints over MaxEndpoints
	Auth      map[string]AuthState `json:"auth"`
	TLS       *TLSInfo             `json:"tls"`
}

const MaxEndpoints = 20_000

const (
	BlockClient  = "client"  // unknown client or token
	BlockOrigin  = "origin"  // another scheme, host or port
	BlockScope   = "scope"   // path or method
	BlockAddress = "address" // the name resolved to an address we don't dial
	BlockBudget  = "budget"  // over the request or time limit
	BlockRequest = "request" // malformed or ambiguous
)

// ProxyErrorHeader is on every answer the proxy made itself, and never on one
// of the target: a refusal must not be taken for the target's 403. Its value is
// a Block* reason or one of ProxyError*.
const (
	ProxyErrorHeader = "X-Warden-Error"
	ProxyErrorAuth   = "auth"   // the actor isn't signed in
	ProxyErrorTarget = "target" // no usable answer came
	ProxyErrorHalted = "halted"
)

// Endpoint is one method and path template as one client used it.
type Endpoint struct {
	Client   string `json:"client"`
	Method   string `json:"method"`
	Path     string `json:"path"` // Template
	Requests int64  `json:"requests"`
	Last     int    `json:"last_status"` // 0: no answer
	// Normal: at least one answer that shows the endpoint exists and works
	// for the actor: below 500 and not 401, 403, 404, 405, 429.
	Normal bool `json:"normal"`
	// Params are the names of parameters this client sent in requests that were
	// answered normally: query, form and multipart names, and members of a JSON
	// body as ZAP names them, since issue.param is compared with these: by
	// their own key wherever they are nested, with an index for each array
	// right around the value ("tags[0]"). Never values. The list is bounded; a
	// name that isn't in it wasn't shown to be tested. It is empty when a
	// request there was refused as malformed or for overriding the method.
	Params []string `json:"params"`
}

// Limits of Endpoint.Params.
const (
	MaxParams    = 256 // names of one endpoint
	MaxParamName = 256 // bytes
)

// TLSInfo is the target's TLS as the proxy saw it.
type TLSInfo struct {
	Version   string    `json:"version"` // "TLS 1.2"
	Cipher    string    `json:"cipher"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotAfter  time.Time `json:"not_after"`
	KeyBits   int       `json:"key_bits"`
	KeyType   string    `json:"key_type"` // RSA, ECDSA, Ed25519
	Signature string    `json:"signature"`
	// VerifyError: expired, not_yet_valid, name_mismatch, untrusted, or "".
	VerifyError string `json:"verify_error"`
	// OldVersions the target also accepts ("TLS 1.0", "TLS 1.1").
	OldVersions []string `json:"old_versions"`
	// OldChecked: the target gave a clear answer about each of them. Without
	// it, a version missing from OldVersions means nothing.
	OldChecked bool `json:"old_checked"`
}

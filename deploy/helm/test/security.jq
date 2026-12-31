# Security properties of a rendered chart. Input: every rendered object, as
# one JSON array (yq -o=json | jq -s). Output: one line per violation; none
# means the render passes. Run by check-security.sh.

def podspec:
  if .kind == "CronJob" then .spec.jobTemplate.spec.template.spec
  elif (.kind | IN("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job")) then .spec.template.spec
  elif .kind == "Pod" then .spec
  else null end;
def id: "\(.kind)/\(.metadata.name)";
def component: .metadata.labels["app.kubernetes.io/component"];
# worker-dast exists only with dast.enabled.
def is_worker: .kind == "Deployment" and (component | IN("worker", "worker-dast"));
def env_of($c; $k): [.[] | select(.kind == "Deployment" and component == $c) | podspec.containers[0].env[]? | select(.name == $k) | .value][0];
def env($k): env_of("worker"; $k);
def config($k): [.[] | select(.kind == "ConfigMap") | .data[$k] // empty][0];
def list_of: (. // "") | split(",") | map(select(. != ""));

# CIDRs as 16-bit groups: 2 for IPv4, 8 for IPv6.
def hex: ascii_downcase | explode | map(if . >= 97 then . - 87 else . - 48 end) | reduce .[] as $d (0; . * 16 + $d);
def cidr: split("/") as $p | ($p[0] | contains(":")) as $v6 |
  { v6: $v6, bits: (($p[1] // (if $v6 then "128" else "32" end)) | tonumber),
    key: (if $v6 then ($p[0] | split("::") | map(split(":") | map(select(. != "") | hex)) |
                      .[0] + (if length > 1 then [range(8 - (.[0] | length) - (.[1] | length)) | 0] + .[1] else [] end))
          else ($p[0] | split(".") | map(tonumber) | [.[0] * 256 + .[1], .[2] * 256 + .[3]]) end) };
# $outer contains $inner (both from cidr).
def covers($outer; $inner):
  ($outer.v6 == $inner.v6) and ($outer.bits <= $inner.bits) and
  all(range($outer.key | length); . as $i | ($outer.bits - 16 * $i) as $b | $b <= 0 or
    (pow(2; 16 - ([$b, 16] | min)) as $d | (($outer.key[$i] / $d) | floor) == (($inner.key[$i] / $d) | floor)));
def private_ranges: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "fc00::/7", "fe80::/10"];
# What a NetworkPolicy peer lets through of the private ranges, one per line.
def leaks:
  if .ipBlock != null then
    (.ipBlock.cidr | cidr) as $c | [(.ipBlock.except // [])[] | cidr] as $ex |
    private_ranges[] | . as $r | cidr as $rc | select(covers($c; $rc) and (any($ex[]; covers(.; $rc)) | not)) | $r
  elif (.namespaceSelector == {}) and ((.podSelector // {}) == {}) then "every Pod in the cluster"
  else empty end;
# What a rule for the targets of dynamic scans gets wrong: a block that is
# neither "anywhere but private" nor one of $allow, or that holds some of $deny.
def target_leaks($allow; $deny):
  if .ipBlock == null then "Pods, not addresses"
  else .ipBlock.cidr as $cidr | ($cidr | cidr) as $c | [(.ipBlock.except // [])[] | cidr] as $ex |
    (if ($cidr | IN("0.0.0.0/0", "::/0")) then leaks elif ($cidr | IN($allow[]) | not) then $cidr else empty end),
    ($deny[] | . as $d | cidr as $dc | select((covers($c; $dc) or covers($dc; $c)) and (any($ex[]; covers(.; $dc)) | not)) | $d) end;
def https_port: (.port | type) == "string" or .port == 443 or .port == 6443
  or ((.endPort != null) and ((.port <= 443 and .endPort >= 443) or (.port <= 6443 and .endPort >= 6443)));

. as $all
| ($all | env("WARDEN_SCAN__KUBE__NAMESPACE")) as $sandbox
| ($all | env("WARDEN_SCAN__KUBE__RUNTIME_CLASS")) as $rc
| ($all | env("WARDEN_SCAN__SANDBOX_BACKEND")) as $backend
| ($all | config("WARDEN_DAST__KUBE_NAMESPACE")) as $dast
| ($all | config("WARDEN_DAST__ALLOW_PRIVATE_CIDRS") | list_of) as $allow
# What targets never include: the operator's list, metadata, and the API
# server's addresses (known from the worker's own rule).
| (($all | config("WARDEN_DAST__DENY_CIDRS") | list_of) + ["169.254.169.254/32", "168.63.129.16/32"]
   + [$all[] | select(.kind == "NetworkPolicy" and component == "worker") | .spec.egress[]? | select(any(.ports[]?; .port == 6443)) | .to[]?.ipBlock.cidr // empty]) as $deny
| ([$sandbox, $dast] | map(select(. != null))) as $scanning
| (
    # The chart never renders secret values.
    ($all[] | select(.kind == "Secret") | "\(id): the chart must not render Secrets"),

    # The worker runs scanners as Pods: no Docker, gVisor RuntimeClass.
    (if $sandbox == null then "worker: WARDEN_SCAN__KUBE__NAMESPACE not set" else empty end),
    (if $backend != "kubernetes" then "worker: sandbox backend is \($backend), want kubernetes" else empty end),
    (if ($rc // "") == "" then "worker: no RuntimeClass" else empty end),

    # Every Pod template.
    ($all[] | select(podspec != null) | . as $o | podspec as $p | id as $n |
      (if $p.securityContext.runAsNonRoot != true then "\($n): pod securityContext.runAsNonRoot is not true" else empty end),
      (if (($p.securityContext.runAsUser // 0) == 0) then "\($n): pod runAsUser is unset or 0" else empty end),
      (if $p.securityContext.seccompProfile.type != "RuntimeDefault" then "\($n): pod seccompProfile is not RuntimeDefault" else empty end),
      (if ($p.hostNetwork or $p.hostPID or $p.hostIPC) then "\($n): uses a host namespace" else empty end),
      (if any($p.volumes[]?; has("hostPath")) then "\($n): mounts a hostPath" else empty end),
      (if $p.enableServiceLinks != false then "\($n): enableServiceLinks is not false" else empty end),
      (if ($o | is_worker) then
         (if $p.automountServiceAccountToken != true then "\($n): the worker needs its token" else empty end)
       elif $p.automountServiceAccountToken != false then "\($n): automountServiceAccountToken is not false"
       else empty end),
      (($p.containers + ($p.initContainers // []))[] | . as $c | "\($n) container \($c.name)" as $cn | $c.securityContext as $s |
        (if $s.allowPrivilegeEscalation != false then "\($cn): allowPrivilegeEscalation is not false" else empty end),
        (if $s.readOnlyRootFilesystem != true then "\($cn): readOnlyRootFilesystem is not true" else empty end),
        (if $s.runAsNonRoot != true then "\($cn): runAsNonRoot is not true" else empty end),
        (if (($s.capabilities.drop // []) | index("ALL")) == null then "\($cn): capabilities not dropped" else empty end),
        (if (($s.capabilities.add // []) | length) > 0 then "\($cn): adds capabilities" else empty end),
        (if $s.privileged == true then "\($cn): privileged" else empty end),
        (if $s.seccompProfile.type != "RuntimeDefault" then "\($cn): seccompProfile is not RuntimeDefault" else empty end),
        (if ($c.image | test("@sha256:[0-9a-f]{64}$") | not) then "\($cn): image \($c.image) is not pinned by digest" else empty end),
        (if $c.resources.limits.memory == null then "\($cn): no memory limit" else empty end),
        (if any($c.ports[]?; .hostPort != null) then "\($cn): hostPort" else empty end),
        (if any($c.volumeMounts[]?; (.mountPath | test("docker.sock|containerd.sock|crio.sock"))) then "\($cn): mounts a container runtime socket" else empty end),
        (if any($c.env[]?; (.name | test("DSN|PASSWORD|SECRET|_KEY")) and has("value") and ((.value | startswith("file:/run/secrets/")) | not)) then "\($cn): a secret setting is not read from a file" else empty end)
      )
    ),

    # Only the migrate Job sees the owner DSN; only the worker the HMAC key.
    ($all[] | select(podspec != null) | . as $o | podspec as $p | id as $n |
      [$p.volumes[]?.secret.items[]?.key] as $keys |
      (if ($o | component) != "migrate" and ($keys | index("WARDEN_MIGRATE__DSN")) then "\($n): mounts WARDEN_MIGRATE__DSN" else empty end),
      (if ($o | is_worker | not) and ($keys | index("WARDEN_SCAN__HMAC_KEY")) then "\($n): mounts WARDEN_SCAN__HMAC_KEY" else empty end)
    ),

    # No secret in a ConfigMap's keys.
    ($all[] | select(.kind == "ConfigMap") | id as $n | (.data // {}) | keys[] | select(test("DSN|PASSWORD|SECRET|_KEY")) | "\($n): \(.) in a ConfigMap"),

    # RBAC: exactly the worker's Role in the sandbox namespace, and at most a
    # get on the one RuntimeClass.
    ($all[] | select(.kind == "Role") | id as $n |
      (if (.metadata.namespace | IN($scanning[]) | not) then "\($n): Role outside the scanner namespaces (\(.metadata.namespace))" else empty end),
      (if .rules != [
          {apiGroups: [""], resources: ["pods"], verbs: ["create", "get", "list", "watch", "delete"]},
          {apiGroups: [""], resources: ["pods/exec"], verbs: ["create"]}
        ] then "\($n): rules differ from pods create/get/list/watch/delete + pods/exec create: \(.rules)" else empty end)
    ),
    ($all[] | select(.kind == "ClusterRole") | id as $n |
      if .rules != [{apiGroups: ["node.k8s.io"], resources: ["runtimeclasses"], resourceNames: [$rc], verbs: ["get"]}]
      then "\($n): a ClusterRole may only get the RuntimeClass \($rc): \(.rules)" else empty end
    ),
    ($all[] | select(.kind == "RoleBinding" or .kind == "ClusterRoleBinding") | id as $n |
      (if (.subjects | length) != 1 or .subjects[0].kind != "ServiceAccount" or (.subjects[0].name | test(if $dast == null then "-worker$" else "-worker(-dast)?$" end) | not)
       then "\($n): binds something other than the worker's ServiceAccount" else empty end),
      # The worker that reads uploads has no rights where there is a network.
      (if $dast != null and .metadata.namespace == $dast and (.subjects[0].name | endswith("-worker-dast") | not)
       then "\($n): binds \(.subjects[0].name) in the DAST namespace" else empty end),
      (if (.roleRef.kind == "ClusterRole" and .kind == "RoleBinding") then "\($n): binds a ClusterRole" else empty end)
    ),
    (if ([$all[] | select(.kind == "Role") | .metadata.namespace] | sort) != ($scanning | sort) then "want exactly one Role per scanner namespace" else empty end),

    # Uploads and dynamic scans never share a worker.
    (if $dast != null then
      (if ($all | env("WARDEN_WORKER__QUEUES")) != "scan,default" then "worker: takes jobs of dynamic scans" else empty end),
      (if ($all | env_of("worker-dast"; "WARDEN_WORKER__QUEUES")) != "dast" then "worker-dast: must take the dast queue only" else empty end)
     else empty end),

    # The DAST namespace: nothing passes but scanner -> proxy:3128, and proxy ->
    # DNS and targets.
    (if $dast != null then
      (if $dast == $sandbox then "DAST and sandbox namespaces are the same" else empty end),
      ([$all[] | select(.kind == "NetworkPolicy" and .metadata.namespace == $dast)] as $nps |
        (if ([$nps[] | select(.spec.podSelector == {} and (.spec.policyTypes | sort) == ["Egress", "Ingress"]
              and .spec.ingress == null and .spec.egress == null)] | length) != 1
         then "DAST namespace \($dast): no deny-all NetworkPolicy (ingress and egress)" else empty end),
        [{port: 3128, protocol: "TCP"}] as $proxy |
        ($nps[] | select(.spec.ingress != null or .spec.egress != null) | id as $n |
          if .spec.podSelector == {matchLabels: {"warden.role": "dast-scanner"}} then
            (if .spec.ingress != null or .spec.egress != [{ports: $proxy, to: [{podSelector: {matchLabels: {"warden.role": "dast-egress"}}}]}]
             then "\($n): a scanner may reach the proxies' port only" else empty end)
          elif .spec.podSelector == {matchLabels: {"warden.role": "dast-egress"}} then
            (if .spec.ingress != [{ports: $proxy, from: [{podSelector: {matchLabels: {"warden.role": "dast-scanner"}}}]}]
             then "\($n): a proxy is reached by scanners only" else empty end)
          else "\($n): allows traffic for \(.spec.podSelector)" end)),
      # The rule without a port number is the one for targets; the others name
      # DNS ports, database and so on.
      ($all[] | select(.kind == "NetworkPolicy" and (.metadata.namespace == $dast or (component | IN("api", "worker-dast")))) | id as $n |
        .spec.egress[]? | select(((.ports // []) | length == 0) or any(.ports[]; .port == null)) |
        if ((.to // []) | length) == 0 then "\($n): an egress rule is open to every address"
        else (.to[] | target_leaks($allow; $deny) | "\($n): the targets' egress rule reaches \(.)") end)
     else empty end),

    # The scanners' namespaces: restricted Pod Security, a quota, no workload of
    # the chart's; the sandbox's denies all both ways.
    ($all[] | select(.kind == "Namespace" and (.metadata.name | IN($scanning[]))) | id as $n |
      if .metadata.labels["pod-security.kubernetes.io/enforce"] != "restricted"
      then "\($n): Pod Security enforce is not restricted" else empty end
    ),
    (if ([$all[] | select(.kind == "NetworkPolicy" and .metadata.namespace == $sandbox
          and .spec.podSelector == {} and (.spec.policyTypes | sort) == ["Egress", "Ingress"]
          and (.spec.ingress == null) and (.spec.egress == null))] | length) != 1
     then "sandbox namespace \($sandbox): no deny-all NetworkPolicy (ingress and egress)" else empty end),
    ($all[] | select(.kind == "NetworkPolicy" and .metadata.namespace == $sandbox and ((.spec.ingress != null) or (.spec.egress != null)))
      | "\(id): allows traffic in the sandbox namespace"),
    ($all[] | select(.kind != "Namespace" and podspec != null) | .metadata.namespace as $ns | select($ns | IN($scanning[]))
      | "\(id): the chart runs a workload in namespace \($ns)"),
    ($scanning[] as $ns | ("ResourceQuota", "LimitRange") as $k |
      if ([$all[] | select(.kind == $k and .metadata.namespace == $ns)] | length) != 1 then "namespace \($ns): no \($k)" else empty end),

    # The worker calls user-given webhook URLs and registries: none of its egress rules may
    # reach private addresses on 443/6443 (the API server's own addresses are
    # listed one by one), so the webhook rule's exclusions mean something.
    ($all[] | select(.kind == "NetworkPolicy" and component == "worker") | id as $n |
      .spec.egress[]? | select(((.ports // []) | length == 0) or any(.ports[]; https_port)) |
      if ((.to // []) | length) == 0 then "\($n): an egress rule on 443/6443 is open to every address"
      else (.to[] | leaks | "\($n): an egress rule on 443/6443 reaches \(.)") end
    ),

    # The admin port (/metrics) is never routed from outside.
    ($all[] | select(.kind == "Ingress") | id as $n | .spec.rules[].http.paths[].backend.service |
      if .port.name != "http" or (.name | endswith("-api") | not) then "\($n): routes to \(.name):\(.port)" else empty end),
    ($all[] | select(.kind == "HTTPRoute") | id as $n | .spec.rules[].backendRefs[] |
      if (.name | endswith("-api") | not) then "\($n): routes to \(.name)" else empty end),
    ($all[] | select(.kind == "Service" and (.spec.type // "ClusterIP") != "ClusterIP") | "\(id): Service type \(.spec.type)")
  )

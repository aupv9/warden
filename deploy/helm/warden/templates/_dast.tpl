{{/* Settings of dynamic scans, for the api and every worker. */}}
{{- define "warden.dastEnv" -}}
{{- $d := .Values.dast -}}
WARDEN_DAST__ENABLED: "true"
WARDEN_DAST__KUBE_NAMESPACE: {{ $d.namespace | quote }}
WARDEN_DAST__ALLOW_PRIVATE_CIDRS: {{ join "," $d.allowPrivateCIDRs | quote }}
WARDEN_DAST__DENY_CIDRS: {{ join "," $d.denyCIDRs | quote }}
WARDEN_DAST__RESOLVERS: {{ join "," $d.resolvers | quote }}
WARDEN_DAST__SLOTS_PER_NODE: {{ $d.slotsPerNode | quote }}
WARDEN_DAST__MAX_RPS: {{ $d.maxRps | quote }}
WARDEN_DAST__MAX_CONNECTIONS: {{ $d.maxConnections | quote }}
WARDEN_DAST__MAX_REQUESTS: {{ $d.maxRequests | int64 | quote }}
WARDEN_DAST__MAX_MINUTES: {{ $d.maxMinutes | quote }}
WARDEN_DAST__RATE_LIMIT_PER_HOUR: {{ $d.rateLimitPerHour | quote }}
WARDEN_DAST__IMAGES__EGRESS: {{ default (include "warden.image" .) $d.images.egress | quote }}
{{- range $t := list "zap" "nuclei" }}
WARDEN_DAST__IMAGES__{{ upper $t }}: {{ required (printf "dast.images.%s is required: a registry reference pinned by @sha256 digest" $t) (index $d.images $t) | quote }}
{{- end }}
{{- end -}}

{{/* An address as a JSON list of its 16-bit groups: 2 for IPv4, 8 for IPv6. */}}
{{- define "warden.ipGroups" -}}
{{- $g := list -}}
{{- if contains ":" . -}}
{{- $halves := splitList "::" . -}}
{{- $head := without (splitList ":" (first $halves)) "" -}}
{{- $tail := list -}}
{{- if gt (len $halves) 1 -}}{{- $tail = without (splitList ":" (last $halves)) "" -}}{{- end -}}
{{- range $head -}}{{- $g = append $g (int64 (printf "0x%s" .)) -}}{{- end -}}
{{- range until (sub 8 (add (len $head) (len $tail)) | int) -}}{{- $g = append $g 0 -}}{{- end -}}
{{- range $tail -}}{{- $g = append $g (int64 (printf "0x%s" .)) -}}{{- end -}}
{{- else -}}
{{- $b := splitList "." . -}}
{{- $g = list (add (mul (index $b 0 | atoi) 256) (index $b 1 | atoi)) (add (mul (index $b 2 | atoi) 256) (index $b 3 | atoi)) -}}
{{- end -}}
{{- toJson $g -}}
{{- end -}}

{{/* "true" when the CIDR "outer" holds all of the CIDR "inner". */}}
{{- define "warden.cidrCovers" -}}
{{- $o := splitList "/" .outer -}}
{{- $i := splitList "/" .inner -}}
{{- $bits := last $o | atoi -}}
{{- if and (eq (contains ":" .outer) (contains ":" .inner)) (le $bits (last $i | atoi)) -}}
{{- $og := include "warden.ipGroups" (first $o) | fromJsonArray -}}
{{- $ig := include "warden.ipGroups" (first $i) | fromJsonArray -}}
{{- $same := true -}}
{{- range $n, $x := $og -}}
{{- $rest := sub $bits (mul 16 $n) | int -}}
{{- if gt $rest 0 -}}
{{- $div := 1 -}}
{{- range until (max 0 (sub 16 $rest) | int) -}}{{- $div = mul $div 2 -}}{{- end -}}
{{- if ne (div (int64 $x) $div) (div (int64 (index $ig $n)) $div) -}}{{- $same = false -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if $same -}}true{{- end -}}
{{- end -}}
{{- end -}}

{{/* A peer for "cidr" without those of "except" that lie in it; nothing when
     one covers it all. */}}
{{- define "warden.dastBlock" -}}
{{- $cidr := .cidr -}}
{{- $except := list -}}
{{- $gone := false -}}
{{- range .except -}}
{{- if include "warden.cidrCovers" (dict "outer" . "inner" $cidr) -}}{{- $gone = true -}}
{{- else if include "warden.cidrCovers" (dict "outer" $cidr "inner" .) -}}{{- $except = append $except . -}}
{{- end -}}
{{- end -}}
{{- if not $gone -}}
- ipBlock:
    cidr: {{ $cidr | quote }}
    {{- with $except | uniq }}
    except:
      {{- range . }}
      - {{ . | quote }}
      {{- end }}
    {{- end }}
{{- end -}}
{{- end -}}

{{/* Where dynamic scans may go, as an egress rule: public addresses and
     dast.allowPrivateCIDRs, never dast.denyCIDRs or the API server. A
     second line behind the proxy's own check (dast.AddressPolicy). The ranges in
     64:ff9b::/96 are private IPv4 addresses behind NAT64; 2002::/16 is 6to4. */}}
{{- define "warden.dastTargetsRule" -}}
{{- $deny := concat .Values.dast.denyCIDRs (include "warden.kubeAPICIDRs" . | fromJsonArray) -}}
{{- $v4 := list "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16" "169.254.0.0/16" "100.64.0.0/10" "127.0.0.0/8" "0.0.0.0/8" "192.0.0.0/24" "224.0.0.0/4" "240.0.0.0/4" "198.18.0.0/15" "168.63.129.16/32" -}}
{{- $v6 := list "fc00::/7" "fe80::/10" "fec0::/10" "ff00::/8" "::/96" "64:ff9b:1::/48" "64:ff9b::a00:0/104" "64:ff9b::ac10:0/108" "64:ff9b::c0a8:0/112" "64:ff9b::a9fe:0/112" "64:ff9b::6440:0/106" "64:ff9b::7f00:0/104" "2002::/16" -}}
- ports: [{ protocol: TCP }]
  to:
    {{- include "warden.dastBlock" (dict "cidr" "0.0.0.0/0" "except" (concat $v4 $deny)) | nindent 4 }}
    {{- include "warden.dastBlock" (dict "cidr" "::/0" "except" (concat $v6 $deny)) | nindent 4 }}
    {{- range .Values.dast.allowPrivateCIDRs }}
    {{- with include "warden.dastBlock" (dict "cidr" . "except" $deny) }}
    {{- . | nindent 4 }}
    {{- end }}
    {{- end }}
{{- end -}}

{{/* DNS for the proxies and the ownership check: the cluster's and
     dast.resolvers. */}}
{{- define "warden.dastDNSRules" -}}
{{ include "warden.egressRule" .Values.networkPolicy.egress.dns }}
{{- range .Values.dast.resolvers }}
{{- $port := regexFind "[0-9]+$" . | int }}
{{- $ip := regexReplaceAll ":[0-9]+$" . "" | trimPrefix "[" | trimSuffix "]" }}
- ports: [{ port: {{ $port }}, protocol: UDP }, { port: {{ $port }}, protocol: TCP }]
  to:
    - ipBlock: { cidr: {{ printf "%s/%s" $ip (ternary "128" "32" (contains ":" $ip)) | quote }} }
{{- end }}
{{- end -}}

{{- define "warden.validateDAST" -}}
{{- $d := .Values.dast -}}
{{- if or (eq $d.namespace .Release.Namespace) (eq $d.namespace .Values.sandbox.namespace) -}}
{{- fail "dast.namespace must differ from the release namespace and from sandbox.namespace, which has no network at all" -}}
{{- end -}}
{{- range $c := $d.allowPrivateCIDRs -}}
{{- /* As dast.ParseAllowPrivate, which would stop every Pod at start. */ -}}
{{- range $n := list "0.0.0.0/8" "127.0.0.0/8" "169.254.0.0/16" "192.0.0.0/24" "224.0.0.0/4" "240.0.0.0/4" "100.100.100.200/32" "168.63.129.16/32" "::/96" "fe80::/10" "fec0::/10" "ff00::/8" "100::/64" "fd00:ec2::/32" "fd20:ce::/32" "64:ff9b:1::/48" -}}
{{- if or (include "warden.cidrCovers" (dict "outer" $c "inner" $n)) (include "warden.cidrCovers" (dict "outer" $n "inner" $c)) -}}
{{- fail (printf "dast.allowPrivateCIDRs: %s covers loopback, link-local or cloud metadata addresses (%s)" $c $n) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- include "warden.checkNamespace" (dict "key" "dast" "values" $d) -}}
{{- /* Also with networkPolicy.enabled=false: the DAST namespace always has its
     policies, and they leave the API server out. */ -}}
{{- $_ := include "warden.kubeAPICIDRs" . -}}
{{- end -}}

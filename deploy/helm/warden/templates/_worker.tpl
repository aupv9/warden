{{/* A worker's Deployment: (dict "ctx" $ "component" "worker" "values" <replicas,
     resources, scratch, scheduling> "grace" <seconds> "maxSurge" 0 or 1
     "queues" <list; empty: every queue>). */}}
{{- define "warden.workerDeployment" -}}
{{- $ctx := .ctx -}}
{{- $c := dict "ctx" .ctx "component" .component -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "warden.fullname" $ctx }}-{{ .component }}
  labels:
    {{- include "warden.componentLabels" $c | nindent 4 }}
spec:
  replicas: {{ .values.replicas }}
  revisionHistoryLimit: 5
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: {{ .maxSurge }}
      maxUnavailable: {{ sub 1 .maxSurge }}
  selector:
    matchLabels:
      {{- include "warden.selectorLabels" $c | nindent 6 }}
  template:
    metadata:
      labels:
        {{- include "warden.componentLabels" $c | nindent 8 }}
      annotations:
        checksum/env: {{ include (print $ctx.Template.BasePath "/configmap.yaml") $ctx | sha256sum }}
        {{- with .values.podAnnotations }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
    spec:
      serviceAccountName: {{ include "warden.fullname" $ctx }}-{{ .component }}
      # Only workers have a token: they talk to the Kubernetes API.
      automountServiceAccountToken: true
      enableServiceLinks: false
      securityContext:
        {{- include "warden.podSecurityContext" $ctx | nindent 8 }}
      {{- with $ctx.Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- if eq .component "worker" }}
      # Running scans finish on stop (they always delete their source): at
      # least scan.timeout + 10 minutes.
      {{- else }}
      # A dynamic scan can take hours: it is cut short, and its proxy ends with
      # the worker's connection.
      {{- end }}
      terminationGracePeriodSeconds: {{ .grace }}
      containers:
        - name: worker
          image: {{ include "warden.image" $ctx }}
          imagePullPolicy: {{ $ctx.Values.image.pullPolicy }}
          command: ["/usr/local/bin/warden-worker"]
          envFrom:
            - configMapRef:
                name: {{ include "warden.fullname" $ctx }}-env
          env:
            {{- range $k, $val := include "warden.workerEnv" $ctx | fromYaml }}
            - name: {{ $k }}
              value: {{ $val | quote }}
            {{- end }}
            {{- with .queues }}
            - name: WARDEN_WORKER__QUEUES
              value: {{ join "," . | quote }}
            {{- end }}
            {{- include "warden.secretEnv" $c | trim | nindent 12 }}
          ports:
            - name: admin
              containerPort: {{ $ctx.Values.admin.port }}
              protocol: TCP
          # The worker has no other HTTP server: probes use the admin listener.
          startupProbe:
            httpGet: { path: /healthz, port: admin }
            periodSeconds: 5
            failureThreshold: 60
          livenessProbe:
            httpGet: { path: /healthz, port: admin }
            periodSeconds: 30
            timeoutSeconds: 5
            failureThreshold: 3
          readinessProbe:
            httpGet: { path: /readyz, port: admin }
            periodSeconds: 30
            timeoutSeconds: 5
            failureThreshold: 3
          securityContext:
            {{- include "warden.containerSecurityContext" $ctx | nindent 12 }}
          resources:
            {{- toYaml .values.resources | nindent 12 }}
          volumeMounts:
            - name: secrets
              mountPath: /run/secrets/warden
              readOnly: true
            - name: scratch
              mountPath: /scratch
            # The intel feeds (KEV, EPSS, OSV); scanner Pods mount the
            # sandbox namespace's claim on the same files.
            - name: mirror
              mountPath: /mirror
              readOnly: true
            - name: tmp
              mountPath: /tmp
      volumes:
        {{- include "warden.secretVolume" $c | nindent 8 }}
        - name: scratch
          emptyDir:
            sizeLimit: {{ .values.scratch.sizeLimit }}
        - name: mirror
          persistentVolumeClaim:
            claimName: {{ include "warden.mirrorClaim" $ctx }}
            readOnly: true
        - name: tmp
          emptyDir:
            sizeLimit: 64Mi
      {{- with .values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with .values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with .values.affinity }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with .values.topologySpreadConstraints }}
      topologySpreadConstraints:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- end -}}

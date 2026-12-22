{{/* The chart's name, or nameOverride. */}}
{{- define "teisync.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* The release's resources: <release>-teisync, or the release name when it already says teisync. */}}
{{- define "teisync.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "teisync.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "teisync.selectorLabels" -}}
app.kubernetes.io/name: {{ include "teisync.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "teisync.labels" -}}
helm.sh/chart: {{ include "teisync.chart" . }}
{{ include "teisync.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: teisync
{{- end }}

{{/* The helm test pod's: the release's, under another name, so no selector of the server's pods takes it. */}}
{{- define "teisync.testLabels" -}}
app.kubernetes.io/name: {{ include "teisync.name" . }}-test
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "teisync.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "teisync.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "teisync.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* "true" when more than one pod may run at once: several replicas, or autoscaling. */}}
{{- define "teisync.multiNode" -}}
{{- if or .Values.autoscaling.enabled (gt (int .Values.replicaCount) 1) }}true{{ end }}
{{- end }}

{{/* Seconds Kubernetes waits after SIGTERM: the server's delay and drain, and a margin. */}}
{{- define "teisync.terminationGrace" -}}
{{- add (int .Values.shutdown.delaySeconds) (int .Values.shutdown.drainSeconds) (int .Values.shutdown.graceSeconds) }}
{{- end }}

{{/*
The configuration the server reads: .Values.config with the keys the chart owns set over it, as YAML (include
returns text; fromYaml turns it back into a map).
*/}}
{{- define "teisync.config" -}}
{{- $cfg := deepCopy (default (dict) .Values.config) }}
{{- $_ := set $cfg "listen" (printf "%s:%d" (include "teisync.host" .Values.listenAddress) (int .Values.ports.http)) }}
{{- $metrics := deepCopy (default (dict) $cfg.metrics) }}
{{- $_ = set $metrics "listen" (printf "%s:%d" (include "teisync.host" .Values.listenAddress) (int .Values.ports.metrics)) }}
{{- $_ = set $cfg "metrics" $metrics }}
{{- $_ = set $cfg "shutdown" (dict "delay_secs" (int .Values.shutdown.delaySeconds) "drain_secs" (int .Values.shutdown.drainSeconds)) }}
{{- if .Values.schema }}
{{- $_ = set $cfg "schema" (printf "/etc/teisync/%s" (include "teisync.schemaFile" .)) }}
{{- end }}
{{- $files := $cfg.files }}
{{- if and (kindIs "map" $files) (eq (toString (get $files "store")) "fs") (not (get $files "dir")) }}
{{- $files = deepCopy $files }}
{{- $_ = set $files "dir" "/var/lib/teisync/files" }}
{{- $_ = set $cfg "files" $files }}
{{- end }}
{{- toYaml $cfg }}
{{- end }}

{{/* An IPv6 address in brackets, for host:port. */}}
{{- define "teisync.host" -}}
{{- if contains ":" . }}[{{ . }}]{{ else }}{{ . }}{{ end }}
{{- end }}

{{/*
A map as TOML, under the table path `path` ("" at the top): its values first (scalars and lists of scalars, as JSON,
which TOML reads the same way: strings, numbers, booleans, arrays), then each map as a [table] and each list of maps
as an [[array of tables]], recursively. Keys come in sorted order; null values are left out.
*/}}
{{- define "teisync.toml" -}}
{{- $path := .path }}
{{- range $k, $v := .table }}
{{- if not (or (kindIs "invalid" $v) (kindIs "map" $v) (include "teisync.tomlTableArray" $v)) }}
{{ include "teisync.tomlKey" $k }} = {{ toJson $v }}
{{- end }}
{{- end }}
{{- range $k, $v := .table }}
{{- $p := include "teisync.tomlKey" $k }}
{{- if $path }}{{ $p = printf "%s.%s" $path $p }}{{ end }}
{{- if kindIs "map" $v }}

[{{ $p }}]
{{- include "teisync.toml" (dict "path" $p "table" $v) }}
{{- else if include "teisync.tomlTableArray" $v }}
{{- range $v }}

[[{{ $p }}]]
{{- include "teisync.toml" (dict "path" $p "table" .) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/* "true" for a non-empty list of maps (an array of tables). */}}
{{- define "teisync.tomlTableArray" -}}
{{- if and (kindIs "slice" .) (gt (len .) 0) }}{{ if kindIs "map" (index . 0) }}true{{ end }}{{ end }}
{{- end }}

{{/* A bare key when it can be one, a quoted key otherwise. */}}
{{- define "teisync.tomlKey" -}}
{{- if regexMatch "^[A-Za-z0-9_-]+$" . }}{{ . }}{{ else }}{{ toJson . }}{{ end }}
{{- end }}

{{/* Settings that can't work, refused at install rather than found in a crash loop or lost with a pod. */}}
{{- define "teisync.validate" -}}
{{- $cfg := .Values.config | default (dict) }}
{{- if not $cfg.tenants }}
{{- fail "config.tenants: at least one tenant is needed (deploy/teisync.example.toml, [[tenants]])" }}
{{- end }}
{{- $multi := include "teisync.multiNode" . }}
{{- $rwx := has "ReadWriteMany" .Values.persistence.accessModes }}
{{- if and $multi .Values.persistence.enabled (not $rwx) }}
{{- fail "persistence: a ReadWriteOnce volume mounts on one node; with more than one replica use ReadWriteMany or no persistence" }}
{{- end }}
{{- /* What the server keeps on disk, and where. */}}
{{- $state := list }}
{{- $files := $cfg.files }}
{{- if and (kindIs "map" $files) (eq (toString (get $files "store")) "fs") }}
{{- if $multi }}
{{- fail "config.files.store = \"fs\" serves files from one pod's disk: with more than one replica (or autoscaling) use store = \"s3\"" }}
{{- end }}
{{- $state = append $state (list "config.files.dir (store = \"fs\")" (default "/var/lib/teisync/files" (get $files "dir"))) }}
{{- end }}
{{- $url := toString (get ($cfg.storage | default (dict)) "url") }}
{{- if hasPrefix "sqlite:" $url }}
{{- if $multi }}
{{- fail "config.storage.url: SQLite serves one node; with more than one replica use Postgres or MySQL" }}
{{- end }}
{{- $state = append $state (list "config.storage.url (SQLite)" (trimPrefix "sqlite:" $url)) }}
{{- end }}
{{- $keys := $cfg.field_keys }}
{{- if and (kindIs "map" $keys) (get $keys "dir") }}
{{- $state = append $state (list "config.field_keys.dir" (get $keys "dir")) }}
{{- end }}
{{- range $state }}
{{- $what := index . 0 }}
{{- $path := toString (index . 1) }}
{{- if or (eq $path "/var/lib/teisync") (hasPrefix "/var/lib/teisync/" $path) }}
{{- if not $.Values.persistence.enabled }}
{{- fail (printf "%s is on /var/lib/teisync, an emptyDir that goes with the pod: turn persistence on" $what) }}
{{- end }}
{{- if and $multi (not $rwx) }}
{{- fail (printf "%s: every replica needs the same directory, a ReadWriteMany volume" $what) }}
{{- end }}
{{- end }}
{{- end }}
{{- if lt (int .Values.shutdown.drainSeconds) 1 }}
{{- fail "shutdown.drainSeconds: at least 1" }}
{{- end }}
{{- if and .Values.httpRoute.enabled (not .Values.httpRoute.parentRefs) }}
{{- fail "httpRoute.parentRefs: name the Gateway (or its listener) the route attaches to" }}
{{- end }}
{{- end }}

{{/* The schema's file name: JSON when it starts with "{", TOML otherwise (the server goes by the extension). */}}
{{- define "teisync.schemaFile" -}}
{{- if hasPrefix "{" (trim .Values.schema) }}schema.json{{ else }}schema.toml{{ end }}
{{- end }}

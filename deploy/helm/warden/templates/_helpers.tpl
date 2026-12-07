{{/*
Common chart helpers.
*/}}

{{- define "warden.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "warden.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "warden.headlessName" -}}
{{- printf "%s-headless" (include "warden.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "warden.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels — applied to every object the chart renders.
*/}}
{{- define "warden.labels" -}}
helm.sh/chart: {{ include "warden.chart" . }}
{{ include "warden.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Selector labels — stable across upgrades; used by Services and the
StatefulSet's pod template selector.
*/}}
{{- define "warden.selectorLabels" -}}
app.kubernetes.io/name: {{ include "warden.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "warden.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "warden.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Name of the chart-managed Secret that holds the postgres connection URL
and the seal token, when literal values were provided in values.yaml.
Existing user Secrets are referenced by name directly and bypass this.
*/}}
{{- define "warden.credentialsSecretName" -}}
{{- printf "%s-credentials" (include "warden.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
True when the chart needs to create its own credentials Secret because
the user passed a literal connectionUrl or token rather than an
existingSecret reference.
*/}}
{{- define "warden.needsCredentialsSecret" -}}
{{- $needPg := and (eq (.Values.storage.existingSecret | default "") "") (ne (.Values.storage.connectionUrl | default "") "") -}}
{{- $needTransit := and (eq .Values.seal.type "transit") (and (eq (.Values.seal.transit.existingSecret | default "") "") (ne (.Values.seal.transit.token | default "") "")) -}}
{{- if or $needPg $needTransit -}}true{{- end -}}
{{- end -}}

{{/*
warden.storageType is storage.type; values written before it existed have
none, and mean postgres.
*/}}
{{- define "warden.storageType" -}}
{{- .Values.storage.type | default "postgres" -}}
{{- end -}}

{{/*
warden.bootstrapHCL is the bootstrap.hcl value, trimmed; null is empty.
*/}}
{{- define "warden.bootstrapHCL" -}}
{{- .Values.bootstrap.hcl | default "" | trim -}}
{{- end -}}

{{/*
warden.preflight enforces fail-fast on values that cannot be deferred
to runtime — calling this from statefulset.yaml (always rendered) makes
helm install / helm template fail with an actionable message instead of
producing manifests that crash-loop at pod startup.
*/}}
{{- define "warden.preflight" -}}
{{- $cmEnabled := .Values.tls.certManager.enabled -}}
{{- if and $cmEnabled .Values.tls.existingSecret -}}
{{- fail "tls.existingSecret and tls.certManager.enabled are mutually exclusive — pick one" -}}
{{- end -}}
{{- if $cmEnabled -}}
{{- if not .Values.tls.certManager.issuerRef.name -}}
{{- fail "tls.certManager.issuerRef.name is required when tls.certManager.enabled=true" -}}
{{- end -}}
{{- else -}}
{{- if not .Values.tls.existingSecret -}}
{{- fail "tls.existingSecret is required (or set tls.certManager.enabled=true): create a kubernetes.io/tls Secret and pass --set tls.existingSecret=<name>" -}}
{{- end -}}
{{- end -}}
{{- $storageType := include "warden.storageType" . -}}
{{- $pgURL := or .Values.storage.existingSecret .Values.storage.connectionUrl -}}
{{- if eq $storageType "postgres" -}}
{{- if not $pgURL -}}
{{- fail "Either storage.existingSecret or storage.connectionUrl must be set so the postgres connection URL can be sourced" -}}
{{- end -}}
{{- else if eq $storageType "pebbledb" -}}
{{- if $pgURL -}}
{{- fail "storage.existingSecret and storage.connectionUrl are for storage.type=postgres: unset them when storage.type=pebbledb" -}}
{{- end -}}
{{- /* Each replica would have a volume, and so a Warden, of its own. */ -}}
{{- if gt (int .Values.replicaCount) 1 -}}
{{- fail (printf "storage.type=pebbledb has no HA: set replicaCount=1, got %d" (int .Values.replicaCount)) -}}
{{- end -}}
{{- else -}}
{{- fail (printf "storage.type must be 'postgres' or 'pebbledb', got %q" $storageType) -}}
{{- end -}}
{{- /*
Kubernetes refuses the volume's change on an existing StatefulSet, but only
once Helm has updated the ConfigMap: the next pod to restart would fail. So
a change of type is refused here, before anything is applied. helm template
finds no StatefulSet, and checks nothing.
*/ -}}
{{- $sts := lookup "apps/v1" "StatefulSet" .Release.Namespace (include "warden.fullname" .) -}}
{{- if $sts -}}
{{- $installed := ternary "pebbledb" "postgres" (not (empty (dig "spec" "volumeClaimTemplates" list $sts))) -}}
{{- if ne $installed $storageType -}}
{{- fail (printf "this release was installed with storage.type=%s, which can't change to %s: nothing moves the data. Install another release instead" $installed $storageType) -}}
{{- end -}}
{{- end -}}
{{- if eq .Values.seal.type "transit" -}}
{{- if not .Values.seal.transit.address -}}
{{- fail "seal.transit.address is required when seal.type=transit" -}}
{{- end -}}
{{- if not .Values.seal.transit.keyName -}}
{{- fail "seal.transit.keyName is required when seal.type=transit" -}}
{{- end -}}
{{- if not (or .Values.seal.transit.existingSecret .Values.seal.transit.token) -}}
{{- fail "Either seal.transit.existingSecret or seal.transit.token must be set when seal.type=transit" -}}
{{- end -}}
{{- else if eq .Values.seal.type "static" -}}
{{- if not .Values.seal.static.existingSecret -}}
{{- fail "seal.static.existingSecret is required when seal.type=static — reference a Secret containing the seal key" -}}
{{- end -}}
{{- else -}}
{{- fail (printf "seal.type must be 'transit' or 'static', got %q" .Values.seal.type) -}}
{{- end -}}
{{- /*
The bootstrap block is the server's to check: its preflight runs when a pod
starts, and a refused block keeps that pod from turning Ready, which stops a
rollout there. The chart refuses only what it renders wrong.
*/ -}}
{{- if regexMatch "(?m)^\\s*bootstrap\\s*\\{" (include "warden.bootstrapHCL" .) -}}
{{- fail "bootstrap.hcl is the body of the bootstrap block: write what goes between \"bootstrap {\" and \"}\"; the chart writes the block around it" -}}
{{- end -}}
{{- $seen := dict -}}
{{- range .Values.bootstrap.files -}}
{{- $name := .name | default "" -}}
{{- if not (and (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $name) (le (len $name) 50)) -}}
{{- fail (printf "bootstrap.files: name %q must be a DNS label of at most 50 characters: lowercase letters, digits and '-'" $name) -}}
{{- end -}}
{{- if hasKey $seen $name -}}
{{- fail (printf "bootstrap.files: name %q is given twice" $name) -}}
{{- end -}}
{{- $_ := set $seen $name true -}}
{{- if eq (not .secret) (not .configMap) -}}
{{- fail (printf "bootstrap.files: entry %q sets both or neither of secret and configMap; set exactly one" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Per-pod api_addr / cluster_addr templates. The HCL is rendered at
warden boot through the env-interpolation pass added in PR 1, so
{{ env "POD_NAME" }} resolves to the actual pod name. The chart's
two outer {{`...`}} keep the inner braces literal in the rendered
ConfigMap.
*/}}
{{/*
warden.tlsSecretName resolves the Secret the StatefulSet mounts at
/certs. Priority:
  1. tls.certManager.enabled with tls.certManager.secretName set
  2. tls.certManager.enabled (derives "{fullname}-tls")
  3. tls.existingSecret (legacy path)
Preflight enforces that exactly one branch is reachable.
*/}}
{{- define "warden.tlsSecretName" -}}
{{- if .Values.tls.certManager.enabled -}}
{{- default (printf "%s-tls" (include "warden.fullname" .)) .Values.tls.certManager.secretName -}}
{{- else -}}
{{- .Values.tls.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "warden.apiAddrTemplate" -}}
https://{{`{{ env "POD_NAME" }}`}}.{{ include "warden.headlessName" . }}.{{ .Release.Namespace }}.svc.cluster.local:8400
{{- end -}}

{{- define "warden.clusterAddrTemplate" -}}
https://{{`{{ env "POD_NAME" }}`}}.{{ include "warden.headlessName" . }}.{{ .Release.Namespace }}.svc.cluster.local:8401
{{- end -}}

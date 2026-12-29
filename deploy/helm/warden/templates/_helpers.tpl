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
existingSecret reference. A badge stands in for either.
*/}}
{{- define "warden.needsCredentialsSecret" -}}
{{- $needPg := and (not .Values.storage.badge) (not .Values.storage.existingSecret) .Values.storage.connectionUrl -}}
{{- $needTransit := and (eq .Values.seal.type "transit") (not .Values.seal.transit.badge) (not .Values.seal.transit.existingSecret) .Values.seal.transit.token -}}
{{- if or $needPg $needTransit -}}true{{- end -}}
{{- end -}}

{{/*
True when the postgres connection URL is read from a Secret. With a badge,
storage.connectionUrl holds no password and is written in the config.
*/}}
{{- define "warden.postgresURLInSecret" -}}
{{- if and (eq (include "warden.storageType" .) "postgres") (or .Values.storage.existingSecret (not .Values.storage.badge)) -}}true{{- end -}}
{{- end -}}

{{/*
True when the transit seal's token is read from a Secret.
*/}}
{{- define "warden.sealTokenInSecret" -}}
{{- if and (eq .Values.seal.type "transit") (not .Values.seal.transit.badge) -}}true{{- end -}}
{{- end -}}

{{/*
warden.signerType is signer.type; values written before it existed have none,
and mean Warden's own keys, as an empty one does.
*/}}
{{- define "warden.signerType" -}}
{{- (.Values.signer | default dict).type | default "" -}}
{{- end -}}

{{/*
True when the transit signer's token is read from a Secret.
*/}}
{{- define "warden.signerTokenInSecret" -}}
{{- if and (eq (include "warden.signerType" .) "transit") (not .Values.signer.transit.badge) -}}true{{- end -}}
{{- end -}}

{{/*
warden.custodians is the custodians value as YAML, for fromYaml, without the
entries set to null, which is how a later values file removes one.
*/}}
{{- define "warden.custodians" -}}
{{- $custodians := dict -}}
{{- range $type, $custodian := .Values.custodians -}}
{{- if $custodian -}}
{{- $_ := set $custodians $type $custodian -}}
{{- end -}}
{{- end -}}
{{- toYaml $custodians -}}
{{- end -}}

{{/*
warden.custodianAudience is the audience of a custodian's token, given its
values.
*/}}
{{- define "warden.custodianAudience" -}}
{{- (.token | default dict).audience | default .address -}}
{{- end -}}

{{/*
warden.custodianVolume is the sources of a custodian's projected volume, as a
YAML list, given its values: the pod's own token under auth_method token_file,
and the client certificate when there is one. Empty for neither.
*/}}
{{- define "warden.custodianVolume" -}}
{{- if eq (.authMethod | default "") "token_file" }}
- serviceAccountToken:
    path: token
    audience: {{ include "warden.custodianAudience" . | quote }}
    expirationSeconds: {{ (.token | default dict).expirationSeconds | default 3600 | int64 }}
{{- end }}
{{- with (.clientCert | default dict).podCertificate }}
- podCertificate:
    {{- /* The key and its chain in one file, so a renewal never parts them. */}}
    {{- merge (dict "credentialBundlePath" "tls.pem") . (dict "keyType" "ECDSAP256") | toYaml | nindent 4 }}
{{- end }}
{{- with (.clientCert | default dict).existingSecret }}
- secret:
    name: {{ . }}
    items:
      - key: tls.crt
        path: tls.crt
      - key: tls.key
        path: tls.key
{{- end }}
{{- end -}}

{{/*
warden.attributes writes the values given as attributes of an HCL block, their
keys in snake case, but for those in skip and the empty ones: the server checks
the rest, so a new attribute needs no change here. Each is text: YAML reads a
name made of digits as a number, and may write another one back. where names
the block in an error.
*/}}
{{- define "warden.attributes" -}}
{{- $skip := .skip -}}
{{- $where := .where -}}
{{- range $key, $value := .values }}
{{- if and (not (has $key $skip)) $value }}
{{- if not (kindIs "string" $value) }}
{{- fail (printf "%s.%s must be text, got a %s: quote it, or pass it with --set-string" $where $key (kindOf $value)) }}
{{- end }}
{{ snakecase $key }} = {{ $value | quote }}
{{- end }}
{{- end }}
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
{{- if .Values.tls.disable -}}
{{- if or $cmEnabled .Values.tls.existingSecret -}}
{{- fail "tls.disable=true renders no TLS listener: unset tls.existingSecret and tls.certManager.enabled" -}}
{{- end -}}
{{- if .Values.tls.requireClientCert -}}
{{- fail "tls.requireClientCert=true needs a TLS listener, and tls.disable=true renders none: unset one of them" -}}
{{- end -}}
{{- else -}}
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
{{- end -}}
{{- $storageType := include "warden.storageType" . -}}
{{- $pgURL := or .Values.storage.existingSecret .Values.storage.connectionUrl -}}
{{- if eq $storageType "postgres" -}}
{{- if not $pgURL -}}
{{- fail "Either storage.existingSecret or storage.connectionUrl must be set so the postgres connection URL can be sourced" -}}
{{- end -}}
{{- if and .Values.storage.badge .Values.storage.existingSecret .Values.storage.connectionUrl -}}
{{- fail "storage.existingSecret and storage.connectionUrl both hold the URL that goes with storage.badge: set one" -}}
{{- end -}}
{{- /* The server would refuse the password, but only once the ConfigMap holds it. */ -}}
{{- if and .Values.storage.badge (regexMatch "://[^/@]*:[^/@]+@|password\\s*=" (.Values.storage.connectionUrl | default "")) -}}
{{- fail "storage.connectionUrl holds a password, and storage.badge yields one: take it out of the URL, which goes into the ConfigMap" -}}
{{- end -}}
{{- else if eq $storageType "pebbledb" -}}
{{- if $pgURL -}}
{{- fail "storage.existingSecret and storage.connectionUrl are for storage.type=postgres: unset them when storage.type=pebbledb" -}}
{{- end -}}
{{- if .Values.storage.badge -}}
{{- fail "storage.badge is for storage.type=postgres: unset it when storage.type=pebbledb" -}}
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
{{- if not .Values.seal.transit.keyName -}}
{{- fail "seal.transit.keyName is required when seal.type=transit" -}}
{{- end -}}
{{- if .Values.seal.transit.badge -}}
{{- range list "address" "namespace" "existingSecret" "token" -}}
{{- if get $.Values.seal.transit . -}}
{{- fail (printf "seal.transit.%s can't be set beside seal.transit.badge: the custodian says how to reach the server and signs in to it" .) -}}
{{- end -}}
{{- end -}}
{{- else -}}
{{- if not .Values.seal.transit.address -}}
{{- fail "seal.transit.address is required when seal.type=transit, unless seal.transit.badge is set" -}}
{{- end -}}
{{- if not (or .Values.seal.transit.existingSecret .Values.seal.transit.token) -}}
{{- fail "One of seal.transit.badge, seal.transit.existingSecret and seal.transit.token must be set when seal.type=transit" -}}
{{- end -}}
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
{{- include "warden.checkFiles" (list "bootstrap.files" .Values.bootstrap.files) -}}
{{- include "warden.checkFiles" (list "caBundles" .Values.caBundles) -}}
{{- $bundles := list -}}
{{- range .Values.caBundles -}}
{{- if eq .name "certs" -}}
{{- fail "caBundles: name \"certs\" would hide the image's public CAs, at /etc/ssl/certs; give it another name" -}}
{{- end -}}
{{- $bundles = append $bundles .name -}}
{{- end -}}
{{- $signerType := include "warden.signerType" . -}}
{{- if eq $signerType "transit" -}}
{{- $transit := .Values.signer.transit -}}
{{- if $transit.badge -}}
{{- range list "address" "namespace" "existingSecret" -}}
{{- if get $transit . -}}
{{- fail (printf "signer.transit.%s can't be set beside signer.transit.badge: the custodian says how to reach the server and signs in to it" .) -}}
{{- end -}}
{{- end -}}
{{- else if not (and $transit.address $transit.existingSecret) -}}
{{- fail "signer.type=transit needs signer.transit.badge, or both signer.transit.address and signer.transit.existingSecret" -}}
{{- end -}}
{{- if $transit.token -}}
{{- fail "signer.transit.token is no value of this chart: name a badge, or a Secret that holds the token in signer.transit.existingSecret" -}}
{{- end -}}
{{- else if $signerType -}}
{{- fail (printf "signer.type must be empty or 'transit', got %q" $signerType) -}}
{{- end -}}
{{- /*
A custodian and its badges are the server's to check too, but for what the
chart fills in: it would be written twice, or name what no pod mounts.
*/ -}}
{{- range $type, $custodian := include "warden.custodians" . | fromYaml -}}
{{- /* In snake case, as the server has them, the chart would miss those it reads. */ -}}
{{- range $key := keys $custodian | sortAlpha -}}
{{- if contains "_" $key -}}
{{- fail (printf "custodians.%s.%s: this chart's keys are in camel case: %s" $type $key (camelcase $key | untitle)) -}}
{{- end -}}
{{- end -}}
{{- range $key, $instead := dict "tokenFile" "token" "audience" "token.audience" "tlsCaCert" "caBundle" "tlsClientCert" "clientCert" "tlsClientKey" "clientCert" -}}
{{- if hasKey $custodian $key -}}
{{- fail (printf "custodians.%s.%s is the chart's to fill in; set %s" $type $key $instead) -}}
{{- end -}}
{{- end -}}
{{- /* Kubernetes takes no audience for its own API's: that token isn't for a custodian. */ -}}
{{- if and (eq ($custodian.authMethod | default "") "token_file") (not (include "warden.custodianAudience" $custodian)) -}}
{{- fail (printf "custodians.%s: set address, or token.audience: the pod's token is issued for it" $type) -}}
{{- end -}}
{{- $clientCert := $custodian.clientCert | default dict -}}
{{- if and $clientCert.existingSecret $clientCert.podCertificate -}}
{{- fail (printf "custodians.%s.clientCert sets both existingSecret and podCertificate; set one" $type) -}}
{{- end -}}
{{- if and $custodian.caBundle (not (has $custodian.caBundle $bundles)) -}}
{{- fail (printf "custodians.%s.caBundle: no caBundles entry is named %q" $type $custodian.caBundle) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
warden.checkFiles checks a list of the Secrets and ConfigMaps to mount, given
the list's name in the values and the list.
*/}}
{{- define "warden.checkFiles" -}}
{{- $list := index . 0 -}}
{{- $seen := dict -}}
{{- range index . 1 -}}
{{- $name := .name | default "" -}}
{{- if not (and (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $name) (le (len $name) 50)) -}}
{{- fail (printf "%s: name %q must be a DNS label of at most 50 characters: lowercase letters, digits and '-'" $list $name) -}}
{{- end -}}
{{- if hasKey $seen $name -}}
{{- fail (printf "%s: name %q is given twice" $list $name) -}}
{{- end -}}
{{- $_ := set $seen $name true -}}
{{- if eq (not .secret) (not .configMap) -}}
{{- fail (printf "%s: entry %q sets both or neither of secret and configMap; set exactly one" $list $name) -}}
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
{{ include "warden.listenerScheme" . }}://{{`{{ env "POD_NAME" }}`}}.{{ include "warden.headlessName" . }}.{{ .Release.Namespace }}.svc.cluster.local:8400
{{- end -}}

{{/*
The cluster port is always mTLS (listener/cluster/listener.go), whatever the
API listener does with tls.disable, and the server rejects any other scheme
for cluster_addr (config/config.go). Its scheme is https unconditionally.
*/}}
{{- define "warden.clusterAddrTemplate" -}}
https://{{`{{ env "POD_NAME" }}`}}.{{ include "warden.headlessName" . }}.{{ .Release.Namespace }}.svc.cluster.local:8401
{{- end -}}

{{/*
warden.listenerScheme is https while the listener runs TLS, http when tls.disable.
*/}}
{{- define "warden.listenerScheme" -}}
{{- if .Values.tls.disable -}}http{{- else -}}https{{- end -}}
{{- end -}}

{{/*
warden.probeScheme is HTTPS while the listener runs TLS, HTTP when tls.disable.
*/}}
{{- define "warden.probeScheme" -}}
{{- if .Values.tls.disable -}}HTTP{{- else -}}HTTPS{{- end -}}
{{- end -}}

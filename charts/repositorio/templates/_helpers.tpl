{{/*
Expand the name of the chart.
*/}}
{{- define "repositorio.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "repositorio.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "repositorio.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "repositorio.labels" -}}
helm.sh/chart: {{ include "repositorio.chart" . }}
{{ include "repositorio.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "repositorio.selectorLabels" -}}
app.kubernetes.io/name: {{ include "repositorio.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Component labels
*/}}
{{- define "repositorio.componentLabels" -}}
{{ include "repositorio.labels" .context }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "repositorio.componentSelectorLabels" -}}
{{ include "repositorio.selectorLabels" .context }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
ServiceAccount name
*/}}
{{- define "repositorio.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "repositorio.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Render container image reference: dict "global" .Values.global "image" .Values.<comp>.image "defaultTag" .Chart.AppVersion
*/}}
{{- define "repositorio.image" -}}
{{- $registry := .global.imageRegistry | default .image.registry -}}
{{- $tag := .global.imageTag | default .image.tag | default .defaultTag -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry .image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .image.repository $tag -}}
{{- end -}}
{{- end }}

{{/*
Render registry container image reference (falls back to backend.image when registry.image fields are empty)
*/}}
{{- define "repositorio.registryImage" -}}
{{- $registry := .Values.global.imageRegistry | default (.Values.registry.image.registry | default .Values.backend.image.registry) -}}
{{- $repository := .Values.registry.image.repository | default .Values.backend.image.repository -}}
{{- $tag := .Values.global.imageTag | default (.Values.registry.image.tag | default (.Values.backend.image.tag | default .Chart.AppVersion)) -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $repository $tag -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end }}

{{/*
Render imagePullSecrets block if any are defined
*/}}
{{- define "repositorio.imagePullSecrets" -}}
{{- $secrets := concat (.Values.global.imagePullSecrets | default list) (.Values.imagePullSecrets | default list) -}}
{{- if $secrets }}
imagePullSecrets:
{{- range $secrets }}
{{- if kindIs "string" . }}
  - name: {{ . }}
{{- else }}
  - {{ toYaml . | nindent 4 | trim }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Validate database configuration
*/}}
{{- define "repositorio.database.validate" -}}
{{- if not .Values.postgresql.enabled -}}
{{- $hasDsnSecret := and .Values.externalDatabase.existingSecret .Values.externalDatabase.existingSecretDsnKey -}}
{{- if and (empty .Values.externalDatabase.dsn) (not $hasDsnSecret) (empty .Values.externalDatabase.host) -}}
{{- fail "When postgresql.enabled is false, set externalDatabase.host, externalDatabase.dsn, or externalDatabase.existingSecret + externalDatabase.existingSecretDsnKey." -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Database DSN (empty when provided via externalDatabase.existingSecretDsnKey)
*/}}
{{- define "repositorio.database.dsn" -}}
{{- if .Values.postgresql.enabled -}}
{{- printf "dbi:Pg:dbname=%s;host=%s-postgresql;port=%d" .Values.postgresql.auth.database (include "repositorio.fullname" .) (int .Values.postgresql.service.port) -}}
{{- else if .Values.externalDatabase.dsn -}}
{{- .Values.externalDatabase.dsn -}}
{{- else if and .Values.externalDatabase.existingSecret .Values.externalDatabase.existingSecretDsnKey -}}
{{- "" -}}
{{- else -}}
{{- $ssl := "" -}}
{{- if .Values.externalDatabase.sslMode -}}
{{- $ssl = printf ";sslmode=%s" .Values.externalDatabase.sslMode -}}
{{- end -}}
{{- printf "dbi:Pg:dbname=%s;host=%s;port=%d%s" .Values.externalDatabase.database .Values.externalDatabase.host (int .Values.externalDatabase.port) $ssl -}}
{{- end -}}
{{- end }}

{{/*
PostgreSQL secret name and password resolution (preserves auto-generated password across upgrades)
*/}}
{{- define "repositorio.postgresql.secretName" -}}
{{- if .Values.postgresql.auth.existingSecret -}}
{{- .Values.postgresql.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-postgresql" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "repositorio.postgresql.passwordKey" -}}
{{- if .Values.postgresql.auth.existingSecret -}}
{{- .Values.postgresql.auth.secretKeys.userPasswordKey | default "password" -}}
{{- else -}}
{{- "password" -}}
{{- end -}}
{{- end }}

{{- define "repositorio.postgresql.password" -}}
{{- if .Values.postgresql.auth.password -}}
{{- .Values.postgresql.auth.password -}}
{{- else -}}
{{- $secretName := printf "%s-postgresql" (include "repositorio.fullname" .) -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $secretName -}}
{{- if and $existing $existing.data (index $existing.data "password") -}}
{{- index $existing.data "password" | b64dec -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Database secret name and password key used by backend and registry
*/}}
{{- define "repositorio.database.secretName" -}}
{{- if .Values.postgresql.enabled -}}
{{- include "repositorio.postgresql.secretName" . -}}
{{- else if .Values.externalDatabase.existingSecret -}}
{{- .Values.externalDatabase.existingSecret -}}
{{- else if .Values.externalDatabase.password -}}
{{- printf "%s-external-db" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "repositorio.database.passwordKey" -}}
{{- if .Values.postgresql.enabled -}}
{{- include "repositorio.postgresql.passwordKey" . -}}
{{- else -}}
{{- .Values.externalDatabase.existingSecretPasswordKey | default "password" -}}
{{- end -}}
{{- end }}

{{/*
Auth secret name (for JWT secret and initial admin password)
*/}}
{{- define "repositorio.auth.secretName" -}}
{{- if .Values.auth.existingSecret -}}
{{- .Values.auth.existingSecret -}}
{{- else if or .Values.auth.jwtSecret (and .Values.auth.initialAdmin.username .Values.auth.initialAdmin.password) -}}
{{- printf "%s-auth" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
Repositories and Trivy Cache PVC names
*/}}
{{- define "repositorio.repositoriesPvcName" -}}
{{- if .Values.persistence.repositories.existingClaim -}}
{{- .Values.persistence.repositories.existingClaim -}}
{{- else -}}
{{- printf "%s-repositories" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "repositorio.trivyCachePvcName" -}}
{{- if .Values.persistence.trivyCache.existingClaim -}}
{{- .Values.persistence.trivyCache.existingClaim -}}
{{- else -}}
{{- printf "%s-trivy-cache" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
Registry validation, secret name, and PVC name
*/}}
{{- define "repositorio.registry.validate" -}}
{{- if .Values.registry.enabled -}}
{{- if not (or (eq .Values.registry.persistence.mode "shared") (eq .Values.registry.persistence.mode "dedicated")) -}}
{{- fail "registry.persistence.mode must be either 'shared' or 'dedicated'." -}}
{{- end -}}
{{- if .Values.registry.auth.enabled -}}
{{- if empty .Values.registry.auth.username -}}
{{- fail "registry.auth.username must be set when registry.auth.enabled is true." -}}
{{- end -}}
{{- if and (empty .Values.registry.auth.password) (empty .Values.registry.auth.existingSecret) -}}
{{- fail "Set registry.auth.password or registry.auth.existingSecret when registry.auth.enabled is true." -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "repositorio.registry.secretName" -}}
{{- if .Values.registry.auth.existingSecret -}}
{{- .Values.registry.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-registry-auth" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "repositorio.registry.pvcName" -}}
{{- if eq .Values.registry.persistence.mode "shared" -}}
{{- include "repositorio.repositoriesPvcName" . -}}
{{- else if .Values.registry.persistence.existingClaim -}}
{{- .Values.registry.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-registry" (include "repositorio.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
Backend and Registry deployment update strategies (default to Recreate for ReadWriteOnce PVCs)
*/}}
{{- define "repositorio.backend.strategy" -}}
{{- if .Values.backend.strategy -}}
{{ toYaml .Values.backend.strategy }}
{{- else if and .Values.persistence.repositories.enabled (has "ReadWriteOnce" .Values.persistence.repositories.accessModes) -}}
type: Recreate
{{- else -}}
type: RollingUpdate
{{- end -}}
{{- end }}

{{- define "repositorio.registry.strategy" -}}
{{- if .Values.registry.strategy -}}
{{ toYaml .Values.registry.strategy }}
{{- else if and (eq .Values.registry.persistence.mode "shared") .Values.persistence.repositories.enabled (has "ReadWriteOnce" .Values.persistence.repositories.accessModes) -}}
type: Recreate
{{- else if and (eq .Values.registry.persistence.mode "dedicated") (has "ReadWriteOnce" .Values.registry.persistence.accessModes) -}}
type: Recreate
{{- else -}}
type: RollingUpdate
{{- end -}}
{{- end }}

{{/*
Backend URL used by Admin UI
*/}}
{{- define "repositorio.admin.apiUrl" -}}
{{- if .Values.admin.apiUrl -}}
{{- .Values.admin.apiUrl -}}
{{- else -}}
{{- printf "http://%s-backend:%d" (include "repositorio.fullname" .) (int .Values.backend.service.port) -}}
{{- end -}}
{{- end }}

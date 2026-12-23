{{- define "pqtk-sidecar.name" -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" }}-pqtk
{{- end }}

{{- define "pqtk-sidecar.labels" -}}
app.kubernetes.io/name: pqtk-sidecar
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{- define "pqtk-sidecar.selector" -}}
app.kubernetes.io/name: pqtk-sidecar
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* The image: a digest wins over a tag. A release must not use a tag alone. */}}
{{- define "pqtk-sidecar.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ required "Set image.digest (sha256:...) or image.tag." .Values.image.tag }}
{{- end -}}
{{- end }}

{{- define "pqtk-sidecar.secret" -}}
{{- if .Values.tls.certManager.enabled -}}
{{ default (printf "%s-tls" (include "pqtk-sidecar.name" .)) .Values.tls.secretName }}
{{- else -}}
{{ required "Set tls.secretName to a Secret of the type kubernetes.io/tls, or set tls.certManager.enabled." .Values.tls.secretName }}
{{- end -}}
{{- end }}

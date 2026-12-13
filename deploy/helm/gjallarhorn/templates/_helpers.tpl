{{- define "gjallarhorn.labels" -}}
app.kubernetes.io/name: gjallarhorn
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end }}
{{- define "gjallarhorn.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}

# Control Plane observability assets

Prometheus alert rules (`prometheus-slo-rules.yaml`) and a Grafana dashboard
(`grafana-slo-dashboard.json`) for the Control Plane's SLOs and CA-signer
availability. The rules also page on every security alert
(`SecurityAlertRaised`, from `sessionlayer_security_alerts_total{kind}`):
break-glass authentication and agent credential clones. `AuditClockSkew`
warns when a replica's clock is more than a minute behind the newest audit event
(`sessionlayer_audit_append_clock_behind_total{stamped="own"}`): clock
synchronisation on every replica is a deployment requirement, because the audit
chain's timestamps rely on it. See `docs/operations/monitoring.md` in the
[Documentation](https://github.com/SessionLayer/Documentation) repo for the
SLOs, the panels, and how these rules fit the platform's RED/saturation
signals.

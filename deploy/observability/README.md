# Control Plane observability assets

Prometheus alert rules (`prometheus-slo-rules.yaml`) and a Grafana dashboard
(`grafana-slo-dashboard.json`) for the Control Plane's SLOs and CA-signer
availability. The rules also page on every security alert
(`SecurityAlertRaised`, from `sessionlayer_security_alerts_total{kind}`):
break-glass authentication and agent credential clones. See `docs/operations/monitoring.md` in the
[Documentation](https://github.com/SessionLayer/Documentation) repo for the
SLOs, the panels, and how these rules fit the platform's RED/saturation
signals.

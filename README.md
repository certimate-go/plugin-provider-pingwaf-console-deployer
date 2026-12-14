# PingWAF console deployment provider

Install `plugin-provider-pingwaf-waf-deployer` alongside this plugin. It supplies the shared `pingwaf` credential form. Use a PingWAF administrator account that has completed the initial password change.

Select **PingWAF - Console** to replace the HTTPS certificate served by the control plane. The plugin sends the full certificate chain and private key to the console TLS endpoint. Site certificates are unchanged. Ensure the new certificate covers the hostname in the credential URL so subsequent deployments can verify TLS.

Run `make test` and `make build` with Go 1.27.4.

[PingWAF console TLS API](https://github.com/shuaiZend/PingWAF/blob/v0.33.37/pingwaf-server/src/api/system_tls.rs) · [Logo source](https://www.pingwaf.com/favicon.svg)

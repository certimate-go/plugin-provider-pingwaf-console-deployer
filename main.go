package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

type deployer struct{ plugin.NoopFinalizer }

//go:embed schema
var schemas embed.FS

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType: "pingwaf-console", AccessProviderType: "pingwaf",
		ProtocolVersion: plugin.ProtocolVersion, Capability: plugin.CapabilityDeploy,
		Category: "other", DisplayNameKey: "plugin.pingwaf-console.name", AccessDisplayNameKey: "plugin.pingwaf.name",
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	config, err := plugin.LoadProviderSchema(schemas)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemas)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{ProviderSchemaJSON: config, I18n: i18n}, nil
}

func (*deployer) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil || strings.TrimSpace(req.Deploy.CertificatePEM) == "" || strings.TrimSpace(req.Deploy.PrivateKeyPEM) == "" {
		return nil, errors.New("certificate and private key are required")
	}
	c, err := login(ctx, req.AccessConfigJSON)
	if err != nil {
		return nil, err
	}
	defer c.http.CloseIdleConnections()

	cert := certificate{CertPEM: req.Deploy.CertificatePEM, KeyPEM: req.Deploy.PrivateKeyPEM}
	var status struct {
		HasCertificate bool `json:"has_certificate"`
	}
	if err := c.request(ctx, http.MethodPut, "/system/tls/certificate", cert, &status); err != nil {
		return nil, fmt.Errorf("replace PingWAF console certificate: %w", err)
	}
	if !status.HasCertificate {
		return nil, errors.New("PingWAF did not confirm the console certificate")
	}
	if logger != nil {
		logger.InfoContext(ctx, "Replaced PingWAF console certificate")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}

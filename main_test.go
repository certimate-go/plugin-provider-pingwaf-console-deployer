package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestConsoleUsesPingWAFAccess(t *testing.T) {
	d := new(deployer)
	meta, err := d.GetMetadata(t.Context())
	if err != nil || meta.ProviderType != "pingwaf-console" || meta.AccessProviderType != "pingwaf" {
		t.Fatalf("unexpected metadata: %+v, %v", meta, err)
	}
	schema, err := d.GetConfigSchema(t.Context())
	if err != nil || len(schema.AccessSchemaJSON) != 0 || !json.Valid(schema.ProviderSchemaJSON) {
		t.Fatalf("expected a deployment schema and no credential schema: %v", err)
	}
}

func TestConsoleDeployment(t *testing.T) {
	for _, tc := range []struct {
		name         string
		loginStatus  int
		loginJSON    string
		uploadStatus int
		uploadJSON   string
		wantError    string
	}{
		{"success", 200, `{"access_token":"test-token"}`, 200, `{"has_certificate":true}`, ""},
		{"denied", 401, "secret-password", 0, "", "401"},
		{"empty token", 200, `{"access_token":""}`, 0, "", "no access token"},
		{"initial password", 200, `{"user":{"must_change_password":true}}`, 0, "", "change the initial password"},
		{"rate limited", 429, "secret-password", 0, "", "retry in 12 seconds"},
		{"rejected", 200, `{"access_token":"test-token"}`, 400, "private-key test-token secret-password", "400"},
		{"not confirmed", 200, `{"access_token":"test-token"}`, 200, `{"has_certificate":false}`, "did not confirm"},
		{"unexpected page", 200, `{"access_token":"test-token"}`, 200, "<html>test-token</html>", "invalid PingWAF JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uploads := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /api/v1/auth/login":
					var creds map[string]string
					if json.NewDecoder(r.Body).Decode(&creds) != nil || creds["email"] != "admin@example.org" || creds["password"] != "secret-password" {
						t.Error("incorrect credentials")
					}
					w.Header().Set("Retry-After", "12")
					w.WriteHeader(tc.loginStatus)
					fmt.Fprint(w, tc.loginJSON)
				case "PUT /api/v1/system/tls/certificate":
					uploads++
					if tc.uploadStatus == 0 {
						t.Error("unexpected upload")
						return
					}
					var data map[string]string
					if r.Header.Get("Authorization") != "Bearer test-token" || json.NewDecoder(r.Body).Decode(&data) != nil ||
						data["cert_pem"] != "full-chain" || data["key_pem"] != "private-key" || len(data) != 2 {
						t.Error("invalid upload request")
					}
					w.WriteHeader(tc.uploadStatus)
					fmt.Fprint(w, tc.uploadJSON)
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
			}))
			defer server.Close()
			req := &plugin.Request{
				AccessConfigJSON: fmt.Sprintf(`{"serverUrl":%q,"email":"admin@example.org","password":"secret-password"}`, server.URL),
				Deploy:           &plugin.DeployPayload{CertificatePEM: "full-chain", PrivateKeyPEM: "private-key"},
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			res, err := new(deployer).Process(t.Context(), req, logger)
			if tc.wantError == "" {
				if err != nil || res == nil || res.Deploy == nil || uploads != 1 {
					t.Fatalf("console deployment: %v, uploads %d", err, uploads)
				}
			} else if err == nil || res != nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected error containing %q, got %v", tc.wantError, err)
			}
			for _, secret := range []string{"secret-password", "test-token", "private-key"} {
				if strings.Contains(fmt.Sprint(err)+logs.String(), secret) {
					t.Fatal("secret in logs or error")
				}
			}
		})
	}
}

func TestNoRedirectWithCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/auth/login" {
			t.Error("followed credential redirect")
			return
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	raw := fmt.Sprintf(`{"serverUrl":%q,"email":"admin@example.org","password":"secret-password"}`, server.URL)
	if _, err := login(t.Context(), raw); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("unexpected result: %v", err)
	}
}

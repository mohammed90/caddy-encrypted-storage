package encryptedstorage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/getsops/sops/v3/keyservice"
)

func TestLocalEncryptUsesProvisionedGCPKMSCredentials(t *testing.T) {
	const configuredToken = "configured-token"
	configuredTokenServer := newTokenServer(configuredToken)
	defer configuredTokenServer.Close()
	environmentTokenServer := newTokenServer("environment-token")
	defer environmentTokenServer.Close()

	t.Setenv("GOOGLE_CREDENTIALS", string(serviceAccountCredentials(t, environmentTokenServer.URL)))
	t.Setenv("GOOGLE_OAUTH_ACCESS_TOKEN", "")
	t.Setenv("SOPS_GCP_KMS_CLIENT_TYPE", "rest")

	var encryptCalls, decryptCalls atomic.Int32
	const resourceID = "projects/test/locations/global/keyRings/test/cryptoKeys/test"
	kmsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+configuredToken {
			http.Error(w, "unexpected credentials", http.StatusUnauthorized)
			return
		}
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, ":encrypt"):
			encryptCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"name":       resourceID,
				"ciphertext": request["plaintext"],
			})
		case strings.HasSuffix(r.URL.Path, ":decrypt"):
			decryptCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"name":      resourceID,
				"plaintext": request["ciphertext"],
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer kmsServer.Close()
	t.Setenv("SOPS_GCP_KMS_ENDPOINT", kmsServer.URL)

	configuredCredentials := serviceAccountCredentials(t, configuredTokenServer.URL)
	keyConfig, err := json.Marshal(map[string]any{
		"type":        "gcp_kms",
		"resource_id": resourceID,
		"credentials": configuredCredentials,
	})
	if err != nil {
		t.Fatal(err)
	}
	local := &Local{Keys: []json.RawMessage{keyConfig}}
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	if err := local.Provision(ctx); err != nil {
		t.Fatalf("provision local provider: %v", err)
	}

	requestKey := &keyservice.Key{
		KeyType: &keyservice.Key_GcpKmsKey{
			GcpKmsKey: &keyservice.GcpKmsKey{ResourceId: resourceID},
		},
	}
	encrypted, err := local.Encrypt(ctx, &keyservice.EncryptRequest{
		Key:       requestKey,
		Plaintext: []byte("data key"),
	})
	if err != nil {
		t.Fatalf("encrypt with provisioned GCP KMS key: %v", err)
	}
	decrypted, err := local.Decrypt(ctx, &keyservice.DecryptRequest{
		Key:        requestKey,
		Ciphertext: encrypted.Ciphertext,
	})
	if err != nil {
		t.Fatalf("decrypt with provisioned GCP KMS key: %v", err)
	}
	if got := string(decrypted.Plaintext); got != "data key" {
		t.Fatalf("decrypted plaintext = %q, want %q", got, "data key")
	}
	if got := encryptCalls.Load(); got != 1 {
		t.Errorf("KMS encrypt calls = %d, want 1", got)
	}
	if got := decryptCalls.Load(); got != 1 {
		t.Errorf("KMS decrypt calls = %d, want 1", got)
	}
}

func newTokenServer(token string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
}

func serviceAccountCredentials(t *testing.T, tokenURL string) json.RawMessage {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "test",
		"private_key_id": "test",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey})),
		"client_email":   "test@example.com",
		"client_id":      "test",
		"token_uri":      tokenURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	return credentials
}

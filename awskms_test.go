package encryptedstorage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/getsops/sops/v3/kms"
)

const (
	awsKMSArn  = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	awsRoleArn = "arn:aws:iam::111122223333:role/caddy"
)

// fakeKMSBlob is the "ciphertext" produced by the fake KMS. It retains the
// request parameters so they can be matched on decryption, as AWS KMS does.
type fakeKMSBlob struct {
	KeyID     string
	Context   map[string]string
	Plaintext []byte
}

// startFakeAWS starts a server faking the subset of AWS KMS and STS used by SOPS,
// and points the AWS SDK to it. The KMS endpoint accepts only requests signed with
// the given access key ID.
func startFakeAWS(t *testing.T, accessKeyID string) (kmsCalls *atomic.Int32) {
	t.Helper()
	kmsCalls = new(atomic.Int32)

	kmsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kmsCalls.Add(1)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		fail := func(kind string) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"__type": kind})
		}
		if !strings.Contains(r.Header.Get("Authorization"), "Credential="+accessKeyID+"/") ||
			!strings.Contains(r.Header.Get("Authorization"), "/us-east-1/kms/") {
			fail("AccessDeniedException")
			return
		}
		var req struct {
			KeyID             string `json:"KeyId"`
			Plaintext         []byte
			CiphertextBlob    []byte
			EncryptionContext map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			fail("SerializationException")
			return
		}
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.Encrypt":
			blob, _ := json.Marshal(fakeKMSBlob{req.KeyID, req.EncryptionContext, req.Plaintext})
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": req.KeyID, "CiphertextBlob": blob})
		case "TrentService.Decrypt":
			var blob fakeKMSBlob
			if err := json.Unmarshal(req.CiphertextBlob, &blob); err != nil ||
				blob.KeyID != req.KeyID || !reflect.DeepEqual(blob.Context, req.EncryptionContext) {
				fail("InvalidCiphertextException")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": req.KeyID, "Plaintext": blob.Plaintext})
		default:
			fail("UnknownOperationException")
		}
	}))
	t.Cleanup(kmsServer.Close)

	stsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("Action") != "AssumeRole" || r.FormValue("RoleArn") != awsRoleArn {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>`+
			`<AccessKeyId>assumed</AccessKeyId><SecretAccessKey>test</SecretAccessKey><SessionToken>test</SessionToken>`+
			`<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	}))
	t.Cleanup(stsServer.Close)

	configFile := filepath.Join(t.TempDir(), "config")
	profile := "[profile caddy]\naws_access_key_id = profile\naws_secret_access_key = test\n"
	if err := os.WriteFile(configFile, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", configFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
	t.Setenv("AWS_ENDPOINT_URL_KMS", kmsServer.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", stsServer.URL)
	return kmsCalls
}

func TestStorageWithAWSKMSEncryption(t *testing.T) {
	for _, tc := range []struct {
		name        string
		accessKeyID string
		envCreds    bool
		config      map[string]any
	}{
		{
			name:        "environment credentials",
			accessKeyID: "environment",
			envCreds:    true,
			config:      map[string]any{},
		},
		{
			name:        "encryption context",
			accessKeyID: "environment",
			envCreds:    true,
			config:      map[string]any{"context": map[string]string{"app": "caddy", "env": "test"}},
		},
		{
			name:        "role",
			accessKeyID: "assumed",
			envCreds:    true,
			config:      map[string]any{"role": awsRoleArn},
		},
		{
			name:        "profile",
			accessKeyID: "profile",
			config:      map[string]any{"aws_profile": "caddy"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kmsCalls := startFakeAWS(t, tc.accessKeyID)
			t.Setenv("AWS_ACCESS_KEY_ID", "")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "")
			if tc.envCreds {
				t.Setenv("AWS_ACCESS_KEY_ID", "environment")
				t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
			}

			tc.config["type"] = "aws_kms"
			tc.config["arn"] = awsKMSArn
			encryption, err := json.Marshal(map[string]any{"provider": "local", "keys": []any{tc.config}})
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			backend, err := json.Marshal(map[string]string{"module": "file_system", "root": dir})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			s := Storage{RawBackend: backend, Encryption: []json.RawMessage{encryption}}
			if err := s.Provision(ctx); err != nil {
				t.Fatalf("provision: %v", err)
			}
			if err := s.Store(ctx, key, []byte(val)); err != nil {
				t.Fatalf("store: %v", err)
			}
			stored, err := os.ReadFile(filepath.Join(dir, key))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(stored), val) {
				t.Fatal("stored file contains the plaintext value")
			}
			got, err := s.Load(ctx, key)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if string(got) != val {
				t.Fatalf("decrypted value = %q, want %q", got, val)
			}
			if calls := kmsCalls.Load(); calls != 2 {
				t.Fatalf("expected 2 KMS calls, got %d", calls)
			}
		})
	}
}

func TestAWSKMSProvision(t *testing.T) {
	t.Setenv("TEST_KMS_ARN", awsKMSArn)
	t.Setenv("TEST_KMS_ROLE", awsRoleArn)
	t.Setenv("TEST_KMS_CONTEXT", "caddy")
	t.Setenv("TEST_KMS_PROFILE", "production")
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	a := AWSKMS{
		ARN:        "{env.TEST_KMS_ARN}",
		Role:       "{env.TEST_KMS_ROLE}",
		Context:    map[string]string{"app": "{env.TEST_KMS_CONTEXT}"},
		AWSProfile: "{env.TEST_KMS_PROFILE}",
	}
	if err := a.Provision(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}
	mk := a.ToMasterkey().(*kms.MasterKey)
	if mk.Arn != awsKMSArn || mk.Role != awsRoleArn || mk.AwsProfile != "production" ||
		len(mk.EncryptionContext) != 1 || *mk.EncryptionContext["app"] != "caddy" {
		t.Fatalf("unexpected master key: %s", mk.ToString())
	}

	for _, arn := range []string{"", "not-an-arn", awsRoleArn, "{env.TEST_KMS_UNSET}"} {
		if err := (&AWSKMS{ARN: arn}).Provision(ctx); err == nil {
			t.Errorf("expected arn %q to be rejected", arn)
		}
	}
}

func TestAWSKMSUnmarshalCaddyfile(t *testing.T) {
	var a AWSKMS
	err := a.UnmarshalCaddyfile(caddyfile.NewTestDispenser(fmt.Sprintf(`aws_kms {
		arn %s
		role %s
		context app caddy
		context env test
		aws_profile production
	}`, awsKMSArn, awsRoleArn)))
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := AWSKMS{
		ARN:        awsKMSArn,
		Role:       awsRoleArn,
		Context:    map[string]string{"app": "caddy", "env": "test"},
		AWSProfile: "production",
	}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("got %+v, want %+v", a, want)
	}

	for _, input := range []string{
		"aws_kms extra",
		"aws_kms {\n arn\n}",
		"aws_kms {\n arn a b\n}",
		"aws_kms {\n arn a\n arn b\n}",
		"aws_kms {\n role a\n role b\n}",
		"aws_kms {\n aws_profile a\n aws_profile b\n}",
		"aws_kms {\n context app\n}",
		"aws_kms {\n context app a\n context app b\n}",
		"aws_kms {\n unknown value\n}",
	} {
		if err := new(AWSKMS).UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Errorf("expected an error for %q", input)
		}
	}
}

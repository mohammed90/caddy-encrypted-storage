package encryptedstorage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"testing"

	filippoage "filippo.io/age"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddytest"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/caddyserver/certmagic"
	"github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/keyservice"
	"google.golang.org/grpc"
)

func must(k *age.MasterKey, e error) *age.MasterKey {
	if e != nil {
		panic(e)
	}
	return k
}

const (
	key       = "complex-data-key"
	val       = "complex-data-value"
	recipient = "age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2"
	ageId     = "AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEW"
	dataDir   = "test-ground"
)

func TestStorageWithAgeEncryption(t *testing.T) {
	if err := os.Mkdir(dataDir, 0755); err != nil {
		t.Errorf("error creating data dir: %s", err)
		t.FailNow()
		return
	}
	t.Cleanup(func() {
		os.RemoveAll(dataDir)
	})
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	s := Storage{
		RawBackend: json.RawMessage(fmt.Sprintf(`{"module": "file_system", "root": "%s"}`, dataDir)),
		Encryption: []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"provider":"local", "keys": [{"type":"age", "recipient": "%s", "identities": ["%s"]}]}`, recipient, ageId))},
	}
	if err := s.Provision(ctx); err != nil {
		t.Errorf("error provisioning: %s", err)
		return
	}
	err := s.Store(ctx, key, []byte(val))
	if err != nil {
		t.Error(err)
	}
	if !s.Exists(ctx, key) {
		t.Errorf("key '%s' should exist", key)
		return
	}

	fdata, err := os.ReadFile(fmt.Sprintf("%s/%s", dataDir, key))
	if err != nil {
		t.Errorf("error reading file: %s", err)
		return
	}
	if bytes.Contains(fdata, []byte(val)) {
		t.Errorf("file data should contain '%s'", val)
		return
	}

	stat, err := s.Stat(ctx, key)
	if err != nil {
		t.Errorf("stat: %v", err)
		return
	}
	if stat == (certmagic.KeyInfo{}) {
		t.Errorf("stat: size mismatch: %d!= %d", stat.Size, len(val))
		return
	}
	data, err := s.Load(ctx, key)
	if err != nil {
		t.Errorf("load: %v", err)
		return
	}
	if string(data) != val {
		t.Errorf("load: data mismatch: %s!= %s", data, val)
		return
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Errorf("delete: %v", err)
		return
	}
	if s.Exists(ctx, key) {
		t.Errorf("key '%s' should not exist", key)
		return
	}
}

func TestAgeMultipleRecipients(t *testing.T) {
	identity1, err := filippoage.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identity2, err := filippoage.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	a := Age{Recipients: []string{identity1.Recipient().String(), identity2.Recipient().String()}}
	if err := a.Provision(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}
	if got := len(a.ToMasterkeys()); got != 2 {
		t.Fatalf("expected 2 master keys, got %d", got)
	}
}

func TestStorageWithMultipleAgeRecipients(t *testing.T) {
	identity1, err := filippoage.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identity2, err := filippoage.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipients := []string{identity1.Recipient().String(), identity2.Recipient().String()}
	identities := []string{identity1.String(), identity2.String()}
	dataDir := t.TempDir()

	writer := provisionAgeStorage(t, dataDir, recipients, identities)
	if err := writer.Store(context.Background(), key, []byte(val)); err != nil {
		t.Fatalf("store: %v", err)
	}

	for i := range recipients {
		t.Run(fmt.Sprintf("recipient_%d", i+1), func(t *testing.T) {
			reader := provisionAgeStorage(t, dataDir, recipients[i:i+1], identities[i:i+1])
			got, err := reader.Load(context.Background(), key)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if string(got) != val {
				t.Fatalf("decrypted value = %q, want %q", got, val)
			}
		})
	}
}

func TestAgeLegacyRecipientJSON(t *testing.T) {
	var a Age
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"recipient":%q,"identities":[%q]}`, recipient, ageId)), &a); err != nil {
		t.Fatalf("unmarshal legacy recipient: %v", err)
	}

	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	if err := a.Provision(ctx); err != nil {
		t.Fatalf("provision legacy recipient: %v", err)
	}
	if got := len(a.ToMasterkeys()); got != 1 {
		t.Fatalf("expected one master key, got %d", got)
	}
	if a.Recipient != "" || len(a.Recipients) != 1 || a.Recipients[0] != recipient {
		t.Fatalf("legacy recipient was not normalized: recipient=%q recipients=%v", a.Recipient, a.Recipients)
	}
}

func TestAgeRecipientsShareKeyGroup(t *testing.T) {
	identity1, err := filippoage.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	identity2, err := filippoage.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	keyConfig, err := json.Marshal(map[string]any{
		"type":       "age",
		"recipients": []string{identity1.Recipient().String(), identity2.Recipient().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	groups, err := loadKeyGroups(ctx, &Remote{Keys: []json.RawMessage{keyConfig}}, "Keys")
	if err != nil {
		t.Fatalf("load key groups: %v", err)
	}
	if len(groups) != 1 {
		t.Fatalf("expected one key group, got %d", len(groups))
	}
	if len(groups[0]) != 2 {
		t.Fatalf("expected two master keys in one group, got %d", len(groups[0]))
	}
}

func TestRemoteProviderKeyService(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	local := &Local{Keys: []json.RawMessage{json.RawMessage(fmt.Sprintf(
		`{"type":"age","recipients":[%q],"identities":[%q]}`, recipient, ageId,
	))}}
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	if err := local.Provision(ctx); err != nil {
		t.Fatalf("provision local key service: %v", err)
	}
	keyservice.RegisterKeyServiceServer(server, local)
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(server.Stop)

	remote := &Remote{
		Address: listener.Addr().String(),
		Keys: []json.RawMessage{json.RawMessage(fmt.Sprintf(
			`{"type":"age","recipients":[%q]}`, recipient,
		))},
	}
	if err := remote.Provision(ctx); err != nil {
		t.Fatalf("provision remote provider: %v", err)
	}
	t.Cleanup(func() {
		if err := remote.Cleanup(); err != nil {
			t.Errorf("clean up remote provider: %v", err)
		}
	})

	client := remote.KeyServiceClient()
	request := &keyservice.EncryptRequest{
		Key: &keyservice.Key{
			KeyType: &keyservice.Key_AgeKey{
				AgeKey: &keyservice.AgeKey{Recipient: recipient},
			},
		},
		Plaintext: []byte(val),
	}
	encrypted, err := client.Encrypt(ctx, request)
	if err != nil {
		t.Fatalf("encrypt through remote key service: %v", err)
	}
	decrypted, err := client.Decrypt(ctx, &keyservice.DecryptRequest{
		Key:        request.Key,
		Ciphertext: encrypted.Ciphertext,
	})
	if err != nil {
		t.Fatalf("decrypt through remote key service: %v", err)
	}
	if string(decrypted.Plaintext) != val {
		t.Fatalf("decrypted plaintext = %q, want %q", decrypted.Plaintext, val)
	}
}

func provisionAgeStorage(t *testing.T, dataDir string, recipients, identities []string) *Storage {
	t.Helper()
	backend, err := json.Marshal(map[string]string{"module": "file_system", "root": dataDir})
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := json.Marshal(map[string]any{
		"provider": "local",
		"keys": []any{map[string]any{
			"type":       "age",
			"recipients": recipients,
			"identities": identities,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, _ := caddy.NewContext(caddy.Context{Context: context.Background()})
	s := &Storage{
		RawBackend: backend,
		Encryption: []json.RawMessage{encryption},
	}
	if err := s.Provision(ctx); err != nil {
		t.Fatalf("provision storage: %v", err)
	}
	return s
}

func TestCaddyfileAdaptToJSON(t *testing.T) {
	testcases := []struct {
		name   string
		input  string
		output string
		fails  bool
	}{
		{
			name: "happy scenario",
			input: fmt.Sprintf(`{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key age {
				recipient %s
				identity %s
			}
		}
	}
}
`, recipient, ageId),
			output: `{
	"storage": {
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption": [
			{
				"keys": [
					{
						"identities": [
							"AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEW"
						],
						"recipients": [
							"age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2"
						],
						"type": "age"
					}
				],
				"provider": "local"
			}
		],
		"module": "encrypted"
	}
}`,
		},
		{
			name: "multiple age recipients",
			input: fmt.Sprintf(`{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key age {
				recipient %s
				recipient %s
				identity %s
			}
		}
	}
}
`, recipient, recipient, ageId),
			output: `{
	"storage": {
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption": [
			{
				"keys": [
					{
						"identities": [
							"AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEW"
						],
						"recipients": [
							"age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2",
							"age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2"
						],
						"type": "age"
					}
				],
				"provider": "local"
			}
		],
		"module": "encrypted"
	}
}`,
		},
		{
			name: "remote provider",
			input: fmt.Sprintf(`{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider remote {
			address localhost:50051
			key age {
				recipient %s
			}
		}
	}
}
`, recipient),
			output: `{
	"storage": {
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption": [
			{
				"address": "localhost:50051",
				"keys": [
					{
						"recipients": [
							"age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2"
						],
						"type": "age"
					}
				],
				"provider": "remote"
			}
		],
		"module": "encrypted"
	}
}`,
		},
		{
			name: "aws kms key",
			input: fmt.Sprintf(`{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key aws_kms {
				arn %s
				role %s
				context app caddy
				aws_profile production
			}
		}
	}
}
`, awsKMSArn, awsRoleArn),
			output: `{
	"storage": {
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption": [
			{
				"keys": [
					{
						"arn": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
						"aws_profile": "production",
						"context": {
							"app": "caddy"
						},
						"role": "arn:aws:iam::111122223333:role/caddy",
						"type": "aws_kms"
					}
				],
				"provider": "local"
			}
		],
		"module": "encrypted"
	}
}`,
		},
	}
	for i, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ok := caddytest.CompareAdapt(t, tc.name, tc.input, "caddyfile", tc.output)
			if !ok {
				t.Errorf("failed to adapt test case number '%d', named '%s'", i, tc.name)
			}
		})

	}
}

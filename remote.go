package encryptedstorage

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/keyservice"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/caddyserver/caddy/v2"
)

func init() {
	caddy.RegisterModule(Remote{})
}

// Remote configures a SOPS key service hosted by a remote gRPC endpoint.
//
// The service handles master-key encryption and decryption requests, while
// Remote supplies the master-key configuration used by SOPS. The connection
// does not use TLS or transport authentication, so it should be protected by
// a trusted network or an encrypted tunnel.
//
// See the SOPS documentation for details about key services:
// https://getsops.io/docs/usage/advanced/#using-sops-key-service
type Remote struct {
	// Address is the gRPC target of the remote SOPS key service, usually
	// in host:port form.
	Address string `json:"address,omitempty"`

	// Keys are the SOPS master keys used to generate and decrypt data keys.
	// Their corresponding private key material must be available to the
	// remote key service.
	Keys []json.RawMessage `json:"keys,omitempty" caddy:"namespace=caddy.storage.encrypted.key inline_key=type"`

	keysGroups []sops.KeyGroup

	conn *grpc.ClientConn
}

// KeyServiceClient returns a client for sending SOPS key-service requests to
// the configured remote endpoint.
func (r *Remote) KeyServiceClient() keyservice.KeyServiceClient {
	return keyservice.NewKeyServiceClient(r.conn)
}

// KeyGroup returns the configured SOPS master keys grouped for encryption.
func (r *Remote) KeyGroup() []sops.KeyGroup {
	return r.keysGroups
}

// CaddyModule returns the Caddy module information for the remote provider.
func (Remote) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "caddy.storage.encrypted.provider.remote",
		New: func() caddy.Module {
			return new(Remote)
		},
	}
}

// Provision loads the configured master keys and creates a gRPC client for
// the remote key service.
func (r *Remote) Provision(ctx caddy.Context) error {
	if strings.TrimSpace(r.Address) == "" {
		return errors.New("field 'address' cannot be empty")
	}
	if len(r.Keys) == 0 {
		return errors.New("field 'keys' cannot be empty")
	}
	keyGroups, err := loadKeyGroups(ctx, r, "Keys")
	if err != nil {
		return err
	}
	r.keysGroups = append(r.keysGroups, keyGroups...)
	c, err := grpc.NewClient(r.Address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("failed to create key service client: %w", err)
	}
	r.conn = c
	return nil
}

// Cleanup closes the connection to the remote key service.
func (r *Remote) Cleanup() error {
	if r.conn == nil {
		return nil
	}
	return r.conn.Close()
}

var (
	_ caddy.Module       = (*Remote)(nil)
	_ caddy.Provisioner  = (*Remote)(nil)
	_ caddy.CleanerUpper = (*Remote)(nil)
	// _ keyservice.KeyServiceServer = (*Remote)(nil)
	_ KeyGroupProvider         = (*Remote)(nil)
	_ KeyServiceClientProvider = (*Remote)(nil)
)

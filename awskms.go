package encryptedstorage

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/getsops/sops/v3/keys"
	"github.com/getsops/sops/v3/kms"

	"github.com/caddyserver/caddy/v2"
)

// awsKMSArnRegex mirrors the pattern SOPS enforces when the key is used, so
// that an invalid ARN is reported at provisioning rather than at first use.
var awsKMSArnRegex = regexp.MustCompile(`^arn:aws[\w-]*:kms:(.+):[0-9]+:(key|alias)/.+$`)

func init() {
	caddy.RegisterModule(AWSKMS{})
}

// AWSKMS uses AWS KMS (Amazon Web Services Key Management Service) for the encryption/decryption.
// The credentials are obtained from the default AWS credential chain, e.g. environment variables,
// shared configuration files, or the instance/container role.
// See more: [https://github.com/getsops/sops](https://github.com/getsops/sops)
type AWSKMS struct {
	// The ARN of the KMS key or alias. The AWS region is derived from it.
	ARN string `json:"arn,omitempty"`

	// The ARN of the IAM role to assume when accessing the key.
	Role string `json:"role,omitempty"`

	// The encryption context, i.e. the additional authenticated data bound to the encrypted data key.
	// It is stored in plaintext along with the encrypted data.
	Context map[string]string `json:"context,omitempty"`

	// The name of the profile in the AWS shared configuration files to use.
	AWSProfile string `json:"aws_profile,omitempty"`

	mk keys.MasterKey
}

// Provision implements caddy.Provisioner.
func (a *AWSKMS) Provision(ctx caddy.Context) error {
	if len(a.ARN) == 0 {
		return errors.New("missing arn")
	}
	r, ok := ctx.Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	if !ok {
		r = caddy.NewReplacer()
	}
	arn := r.ReplaceKnown(a.ARN, "")
	if !awsKMSArnRegex.MatchString(arn) {
		return fmt.Errorf("invalid AWS KMS key arn: '%s'", arn)
	}
	var encryptionContext map[string]*string
	if len(a.Context) > 0 {
		encryptionContext = make(map[string]*string, len(a.Context))
		for k, v := range a.Context {
			value := r.ReplaceKnown(v, "")
			encryptionContext[k] = &value
		}
	}
	a.mk = kms.NewMasterKeyWithProfile(
		arn,
		r.ReplaceKnown(a.Role, ""),
		encryptionContext,
		r.ReplaceKnown(a.AWSProfile, ""),
	)
	return nil
}

// CaddyModule implements caddy.Module.
func (AWSKMS) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID: "caddy.storage.encrypted.key.aws_kms",
		New: func() caddy.Module {
			return new(AWSKMS)
		},
	}
}

// ToMasterkey implements MasterkeyConverter.
func (a *AWSKMS) ToMasterkey() keys.MasterKey {
	return a.mk
}

var (
	_ caddy.Module       = (*AWSKMS)(nil)
	_ caddy.Provisioner  = (*AWSKMS)(nil)
	_ MasterkeyConverter = (*AWSKMS)(nil)
)

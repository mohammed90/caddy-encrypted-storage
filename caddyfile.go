package encryptedstorage

import (
	"encoding/json"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func (s *Storage) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.ArgErr()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "backend":
			if !d.NextArg() {
				return d.ArgErr()
			}
			if s.RawBackend != nil {
				return d.Err("backend module already specified")
			}
			name := d.Val()
			modID := "caddy.storage." + name
			unm, err := caddyfile.UnmarshalModule(d, modID)
			if err != nil {
				return err
			}
			backend, ok := unm.(caddy.StorageConverter)
			if !ok {
				return d.Errf("module %s (%T) is not a supported storage implementation (requires caddy.StorageConvertor)", modID, unm)
			}
			s.RawBackend = caddyconfig.JSONModuleObject(backend, "module", name, nil)
		case "provider":
			if !d.NextArg() {
				return d.ArgErr()
			}
			name := d.Val()
			modID := "caddy.storage.encrypted.provider." + name
			unm, err := caddyfile.UnmarshalModule(d, modID)
			if err != nil {
				return err
			}
			s.Encryption = append(s.Encryption, caddyconfig.JSONModuleObject(unm, "provider", name, nil))
		default:
			return d.Errf("unrecognized parameter '%s'", d.Val())
		}
	}
	return nil
}

func (s *Local) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.ArgErr()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			name := d.Val()
			modID := "caddy.storage.encrypted.key." + name
			unm, err := caddyfile.UnmarshalModule(d, modID)
			if err != nil {
				return err
			}
			_, singularConverter := unm.(MasterkeyConverter)
			_, pluralConverter := unm.(MasterkeysConverter)
			if !singularConverter && !pluralConverter {
				return d.Errf("module %s (%T) is not a supported storage implementation (requires caddy.StorageConvertor)", modID, unm)
			}
			s.Keys = append(s.Keys, caddyconfig.JSONModuleObject(unm, "type", name, nil))
		default:
			return d.Errf("unrecognized parameter '%s'", d.Val())
		}
	}
	return nil
}

func (r *Remote) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.ArgErr()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "address":
			if !d.NextArg() {
				return d.ArgErr()
			}
			address := d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
			if r.Address != "" {
				return d.Err("address already specified")
			}
			r.Address = address
		case "key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			name := d.Val()
			modID := "caddy.storage.encrypted.key." + name
			unm, err := caddyfile.UnmarshalModule(d, modID)
			if err != nil {
				return err
			}
			_, singularConverter := unm.(MasterkeyConverter)
			_, pluralConverter := unm.(MasterkeysConverter)
			if !singularConverter && !pluralConverter {
				return d.Errf("module %s (%T) is not a supported key implementation", modID, unm)
			}
			r.Keys = append(r.Keys, caddyconfig.JSONModuleObject(unm, "type", name, nil))
		default:
			return d.Errf("unrecognized parameter '%s'", d.Val())
		}
	}
	return nil
}

func (s *Age) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.ArgErr()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "recipient":
			if !d.NextArg() {
				return d.ArgErr()
			}
			s.Recipients = append(s.Recipients, d.Val())
		case "identity":
			if !d.NextArg() {
				return d.ArgErr()
			}
			s.Identities = append(s.Identities, d.Val())
		default:
			return d.Errf("unrecognized parameter '%s'", d.Val())
		}
	}
	return nil
}

func (s *GCPKMS) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.ArgErr()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "resource_id":
			if !d.NextArg() {
				return d.ArgErr()
			}
			if len(s.ResourceID) > 0 {
				return d.Err("resource_id already specified")
			}
			s.ResourceID = d.Val()
		case "credentials":
			if !d.NextArg() {
				return d.ArgErr()
			}
			s.Credentials = json.RawMessage(d.Val())
		default:
			return d.Errf("unrecognized parameter '%s'", d.Val())
		}
	}
	return nil
}

func (s *AWSKMS) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return d.ArgErr()
	}
	if d.NextArg() {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		param := d.Val()
		args := d.RemainingArgs()
		switch param {
		case "arn":
			if len(args) != 1 {
				return d.ArgErr()
			}
			if len(s.ARN) > 0 {
				return d.Err("arn already specified")
			}
			s.ARN = args[0]
		case "role":
			if len(args) != 1 {
				return d.ArgErr()
			}
			if len(s.Role) > 0 {
				return d.Err("role already specified")
			}
			s.Role = args[0]
		case "context":
			if len(args) != 2 {
				return d.ArgErr()
			}
			if _, ok := s.Context[args[0]]; ok {
				return d.Errf("context '%s' already specified", args[0])
			}
			if s.Context == nil {
				s.Context = make(map[string]string)
			}
			s.Context[args[0]] = args[1]
		case "aws_profile":
			if len(args) != 1 {
				return d.ArgErr()
			}
			if len(s.AWSProfile) > 0 {
				return d.Err("aws_profile already specified")
			}
			s.AWSProfile = args[0]
		default:
			return d.Errf("unrecognized parameter '%s'", param)
		}
	}
	return nil
}

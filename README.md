Caddy Encrypted Storage
======================

The Caddy Encrypted Storage plugin is a storage plugin for Caddy that encrypts and decrypts files on the fly using [SOPS](https://github.com/getsops/sops).

## Install

Like all other Caddy modules, you can build Caddy with this plugin using `xcaddy`:

```shell
xcaddy build --with github.com/mohammed90/caddy-encrypted-storage
```

## Data Sample

The stored data is a JSON object. A run with the sample data in the module tests produces the following file stored in the backing storage:

```json
{
	"data": "ENC[AES256_GCM,data:BbJmihdruQHuFGYx1B6hb0AL,iv:xpaItMxmt7ZEUzC5q2jugwyDsipfApTzFkm7zzyG3bI=,tag:53XIOqcvYx6hdW91Hynwhg==,type:str]",
	"sops": {
		"kms": null,
		"gcp_kms": null,
		"azure_kv": null,
		"hc_vault": null,
		"age": [
			{
				"recipient": "age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2",
				"enc": "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBkOEIzME1kNzhuaDVaRWh6\neTduK29lenZvNU9oejBLV2xkL2hOaVJ4Sml3CjY4NkVmT1h0bFE0ZXFiNmlPUTMz\nRXZNVVlhbEs0Um1ZM3BNbkx3WUZPam8KLS0tIEdIU295WGs2MmIvb0VPVCthZkwr\nN25aSi8yU3dsVlBxeHlnRkVLQlNjcWsKNaaOKatV+ncmpEYVuR4g40Njv8RIce+d\nMTV1koLrdXYFA5k0Xtjs/Xg9NocYFfs8aW2XgX8J3mSoy6lVKMwBsQ==\n-----END AGE ENCRYPTED FILE-----\n"
			}
		],
		"lastmodified": "2023-10-30T13:06:37Z",
		"mac": "ENC[AES256_GCM,data:kQLUguFnLQCT50fuHL7L3xeHoMTbC7JKLker1Y2S4prSZbu5QfJ5D44nd/ETpMMak/LFvRnhIEsBkeBNZxpcsTGkyMpAN8GG9C9+Cc2YAgPvm7Ubl+pQuPUp84ExXk7896l7zwWlY1XrITOiZ5PsZOiy1ZbMV+WEG6YQ5QWk4JY=,iv:+VnRSwOWupu1dlfeCG+aZU4yNuH0B2eVvkvHgXJbxTE=,tag:+lU43WSEp489EcV7RPhJ6w==,type:str]",
		"pgp": null,
		"version": ""
	}
}
```

## Example

### Caddyfile

Configuring the default storage module for Caddy in the Caddyfile is done using the `storage` global option.

```caddyfile
{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key age {
				recipient age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2
				identity AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEWCDU4ED9U89E3PZMASSMC46SX99PEW
			}
		}
	}
}
https://example.com {
	respond "Howdy!"
}
```

The configuration accepts multiple recipients and identities. Repeat `recipient` and `identity` to add them:

```caddyfile
{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key age {
				recipient age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2
				recipient {$AGE_RECIPIENT_2}
				identity AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEW
			}
		}
	}
}
```

Recipient and identity values can be determined via [environment variables](https://caddyserver.com/docs/caddyfile/concepts#environment-variables).

```caddyfile
{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key age {
				recipient age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2
				identity AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEWCDU4ED9U89E3PZMASSMC46SX99PEW
				identity {$AGE_SECRET_KEY}
			}
		}
	}
}
https://example.com {
	respond "Howdy!"
}
```

The configuration values can also be extracted via [placeholders](https://caddyserver.com/docs/conventions#placeholders).

```caddyfile
{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key age {
				recipient {env.AGE_RECIPIENT}
				identity {env.AGE_SECRET}
			}
		}
	}
}
https://example.com {
	respond "Howdy!"
}
```

### AWS KMS

The `aws_kms` key type uses a key managed by [AWS KMS](https://aws.amazon.com/kms/). Only `arn` is required:

```caddyfile
{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider local {
			key aws_kms {
				arn arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
				role arn:aws:iam::111122223333:role/caddy
				context app caddy
				aws_profile production
			}
		}
	}
}
```

- `arn`: the ARN of the KMS key or alias. The AWS region is derived from it.
- `role`: the ARN of an IAM role to assume when accessing the key.
- `context`: a key and value of the [encryption context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html). Repeat it to add more pairs. The encryption context is not secret; it is stored in plaintext along with the encrypted data.
- `aws_profile`: the name of the profile to use from the AWS shared configuration files.

Credentials are obtained from the [default AWS credential chain](https://docs.aws.amazon.com/sdkref/latest/guide/standardized-credentials.html), e.g. the `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` environment variables, the shared configuration files, or the role of the instance or container. The identity used needs the `kms:Encrypt` and `kms:Decrypt` permissions on the key.

The equivalent JSON for the key is:

```json
{
	"type": "aws_kms",
	"arn": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
	"role": "arn:aws:iam::111122223333:role/caddy",
	"context": {
		"app": "caddy"
	},
	"aws_profile": "production"
}
```

### Remote provider

The `remote` provider sends SOPS key-service gRPC requests to the configured address for data-key encryption and decryption. The remote endpoint must implement the SOPS `KeyService` protocol. Configure the endpoint and the public key information used to wrap data keys:

```caddyfile
{
	storage encrypted {
		backend file_system {
			root /var/caddy/storage
		}
		provider remote {
			address keyservice.example.com:50051
			key age {
				recipient age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2
			}
		}
	}
}
```

The `key` entries describe the master keys to SOPS; the matching private key material must be available to the remote key service. For example, with an age key, configure the age recipient here and make the corresponding identity available to the remote service.

The provider currently connects using gRPC without TLS or other transport-level authentication, matching the SOPS CLI key-service client. Use only a trusted network or protect the connection with an encrypted and authenticated tunnel. The `address` value is a gRPC target, typically `host:port`.

### JSON

The simplest configuration of this module can be as follows:

```json
{
	"storage": {
		"module": "encrypted",
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption":[
			{
				"provider": "local",
				"keys": [
					{
						"type": "age",
						"recipients": [
							"age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2",
							"{env.AGE_RECIPIENT_2}"
						],
						"identities": ["AGE-SECRET-KEY-16E6P6H93CXNPZQRJVNA5NMK4X06ZHCDU4ED9U89E3PZMASSMC46SX99PEW"]
					}
				]
			}
		]
	}
	// ... rest of Caddy configuration
}
```

For a remote key service, set the provider to `remote` and provide its gRPC address and key configuration as part of the encrypted storage module:

```json
{
	"storage": {
		"module": "encrypted",
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption": [
			{
				"provider": "remote",
				"address": "keyservice.example.com:50051",
				"keys": [
					{
						"type": "age",
						"recipients": ["age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2"]
					}
				]
			}
		]
	}
}
```

The module supports replaceable values ([placeholders](https://caddyserver.com/docs/conventions#placeholders)) where the actual values can be obtained from Caddy runtime or the environment. For instance, the earlier configuration can be changed to:

```json
{
	"storage": {
		"module": "encrypted",
		"backend": {
			"module": "file_system",
			"root": "/var/caddy/storage"
		},
		"encryption":[
			{
				"provider": "local",
				"keys": [
					{
						"type": "age",
						"recipient": "age1pjtsgtdh79nksq08ujpx8hrup0yrpn4sw3gxl4yyh0vuggjjp3ls7f42y2",
						"identities": ["{env.AGE_IDENTITY_0}"]
					}
				]
			}
		]
	}
	// ... rest of Caddy configuration
}
```

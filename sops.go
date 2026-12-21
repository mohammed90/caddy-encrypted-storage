package encryptedstorage

import (
	"fmt"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/keyservice"
)

func decryptTree(tree *sops.Tree, keyServices []keyservice.KeyServiceClient, cipher sops.Cipher) ([]byte, error) {
	dataKey, err := tree.Metadata.GetDataKeyWithKeyServices(keyServices, nil)
	if err != nil {
		return nil, fmt.Errorf("could not retrieve key: %w", err)
	}

	computedMAC, err := tree.Decrypt(dataKey, cipher)
	if err != nil {
		return nil, fmt.Errorf("error decrypting tree: %w", err)
	}

	fileMAC, err := cipher.Decrypt(
		tree.Metadata.MessageAuthenticationCode,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		return nil, fmt.Errorf("could not decrypt MAC: %w", err)
	}
	if fileMAC != computedMAC {
		if fileMAC == "" {
			fileMAC = "no MAC"
		}
		return nil, fmt.Errorf("MAC mismatch: file has %v, computed %v", fileMAC, computedMAC)
	}

	return dataKey, nil
}

func encryptTree(tree *sops.Tree, cipher sops.Cipher, dataKey []byte) error {
	unencryptedMAC, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		return fmt.Errorf("error encrypting tree: %w", err)
	}

	tree.Metadata.LastModified = time.Now().UTC()
	encryptedMAC, err := cipher.Encrypt(
		unencryptedMAC,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("could not encrypt MAC: %w", err)
	}
	tree.Metadata.MessageAuthenticationCode = encryptedMAC

	return nil
}

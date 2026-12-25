package uploader

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
)

// pushLeaf is the Push helper for Shape == Leaf. Encrypts the plaintext
// in one piece, uploads to 0g-storage, and returns a chain.IntelligentData
// pointing at the resulting ciphertext blob. Its dataDescription also names
// ref (the upstream record's, upstream.go), when ref is set.
func (u *Uploader) pushLeaf(
	ctx context.Context,
	role string,
	plaintext []byte,
	dataKey []byte,
	ref *upstreamRef,
) (chain.IntelligentData, error) {
	ciphertext, err := dataplane.Encrypt(plaintext, dataKey)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("encrypt %s: %w", role, err)
	}
	root, err := u.put(ctx, ciphertext)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("upload %s: %w", role, err)
	}
	desc := onChainDescription{
		Role: role,
		StoragePtr: storagePtr{
			RootHash: "0x" + hex.EncodeToString(root[:]),
			Indexer:  u.indexerURL,
			Size:     len(ciphertext),
			Storage:  u.storageTag,
		},
		Encryption: "AES-GCM-256",
		Upstream:   ref,
	}
	if u.plaintextCommitments {
		desc.Commitments = commitmentsOf(leafCommitment(dataKey, role, root, plaintext))
	}
	descJSON, err := json.Marshal(desc)
	if err != nil {
		return chain.IntelligentData{}, fmt.Errorf("marshal dataDescription: %w", err)
	}
	return chain.IntelligentData{
		DataDescription: string(descJSON),
		DataHash:        root,
	}, nil
}

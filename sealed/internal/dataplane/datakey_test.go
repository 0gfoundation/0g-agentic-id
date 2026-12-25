package dataplane

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/hybridkem"
)

func TestOpenDataKeyTakesBothForms(t *testing.T) {
	priv, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := hybridkem.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sealPriv, sealPub := crypto.FromECDSA(priv), crypto.CompressPubkey(&priv.PublicKey)
	dataKey := bytes.Repeat([]byte{7}, 32)
	ecies, err := SealDataKey(dataKey, sealPub)
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := hybridkem.Seal(sealPub, kem.Public(), hybridkem.ContextDataKey, dataKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		sealed []byte
		kem    *hybridkem.Key
		ok     bool
	}{
		{"ecies", ecies, kem, true},
		{"ecies, no ML-KEM key", ecies, nil, true},
		{"hybrid", hybrid, kem, true},
		{"hybrid, no ML-KEM key", hybrid, nil, false},
	} {
		got, err := OpenDataKey(test.sealed, sealPriv, test.kem)
		if (err == nil) != test.ok || (test.ok && !bytes.Equal(got, dataKey)) {
			t.Errorf("%s: %x, %v", test.name, got, err)
		}
	}
}

package opgrant

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/eip712"
)

const (
	DomainV1 = "AgenticID.Operator.v1"
	DomainV2 = "AgenticID.Operator.v2"
)

const (
	Start       = "start"
	Stop        = "stop"
	Recreate    = "recreate"
	Retry       = "retry"
	Status      = "status"
	Session     = "session"
	Logs        = "logs"
	Settings    = "settings"
	Credentials = "credentials"
	Merge       = "merge"
)

var Permissions = []string{Start, Stop, Recreate, Retry, Status, Session, Logs, Settings, Credentials, Merge}

var sealedTags = map[string]string{
	"0GSealAuth":           Session,
	"0GSealClaim":          Session,
	"0GSealClear":          Session,
	"0GSealCompact":        Session,
	"0GSealRestart":        Session,
	"0GSealSettings":       Settings,
	"0GSealCredentials":    Credentials,
	"0GSealCredAudit":      Credentials,
	"0GSealCredBrowser":    Credentials,
	"0GSealCredDisconnect": Credentials,
	"0GSealCredLogin":      Credentials,
	"0GSealCredPending":    Credentials,
	"0GSealCredDecide":     Credentials,
	"0GSealLog":            Logs,
	"0GSealSignatures":     Logs,
	"0GSealMerge":          Merge,
}

const (
	CredentialSetPermission = Credentials
	ApprovalPermission      = Credentials
)

func TagPermission(tag string) (permission string, ok bool) {
	permission, ok = sealedTags[tag]
	return permission, ok
}

func v1Permissions(allowRecreate bool) []string {
	if allowRecreate {
		return []string{Start, Stop, Recreate}
	}
	return []string{Start, Stop}
}

type Wire struct {
	Version          int64  `json:"version"`
	SignedMessageB64 string `json:"signed_message_b64"`
	Signature        string `json:"signature"`
}

type Scope struct {
	ChainID  uint64
	Contract common.Address
	SealID   string
}

type Grant struct {
	Version     int64
	Domain      string
	Owner       common.Address
	Operator    common.Address
	Permissions []string
	Unknown     []string
	ExpiresAt   int64
	IssuedAt    int64
}

type directive struct {
	Domain        string      `json:"domain"`
	ChainID       *uint64     `json:"chain_id"`
	Contract      string      `json:"contract"`
	SealID        string      `json:"seal_id"`
	Owner         string      `json:"owner"`
	BaseVersion   *int64      `json:"base_version"`
	Operator      *string     `json:"operator"`
	AllowRecreate *bool       `json:"allow_recreate"`
	Permissions   *[]string   `json:"permissions"`
	ExpiresAt     *int64      `json:"expires_at"`
	IssuedAt      *int64      `json:"issued_at"`
	Checkpoint    *checkpoint `json:"checkpoint"`
}

type checkpoint struct {
	Number uint64 `json:"number"`
	Hash   string `json:"hash"`
}

var (
	ErrRevoked       = errors.New("the grant names no operator (revoked)")
	ErrNoGrant       = errors.New("this boot has no operator grant")
	ErrNotOperator   = errors.New("the signer is not the operator the grant names")
	ErrPreviousOwner = errors.New("the grant was signed by a previous owner")
	ErrExpired       = errors.New("the operator grant expired")
	ErrNotPermitted  = errors.New("the operator grant does not include this permission")
)

func Parse(w Wire, s Scope) (*Grant, error) {
	raw, err := base64.StdEncoding.DecodeString(w.SignedMessageB64)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("signed_message_b64 is not base64")
	}
	sig, err := eip712.DecodeSignature(w.Signature)
	if err != nil {
		return nil, err
	}
	signer, err := eip712.Recover(common.BytesToHash(personalDigest(raw)), sig)
	if err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d directive
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("directive: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("directive: trailing data after the JSON object")
	}

	var perms []string
	switch d.Domain {
	case DomainV1:
		if d.AllowRecreate == nil || d.Permissions != nil {
			return nil, errors.New("a v1 directive has allow_recreate and no permissions")
		}
		perms = v1Permissions(*d.AllowRecreate)
	case DomainV2:
		if d.Permissions == nil || d.AllowRecreate != nil {
			return nil, errors.New("a v2 directive has permissions and no allow_recreate")
		}
		perms = *d.Permissions
	default:
		return nil, fmt.Errorf("directive domain %q is not %s or %s", d.Domain, DomainV1, DomainV2)
	}
	if d.ChainID == nil || d.BaseVersion == nil || d.ExpiresAt == nil || d.IssuedAt == nil {
		return nil, errors.New("directive: chain_id, base_version, expires_at and issued_at are required")
	}
	if *d.ChainID != s.ChainID {
		return nil, fmt.Errorf("the grant is for chain %d, this agent runs on %d", *d.ChainID, s.ChainID)
	}
	contract, err := eip712.Address(d.Contract)
	if err != nil || contract != s.Contract {
		return nil, errors.New("the grant is for another AgenticID contract")
	}
	if !sameSeal(d.SealID, s.SealID) {
		return nil, errors.New("the grant is for another agent")
	}
	owner, err := eip712.Address(d.Owner)
	if err != nil {
		return nil, fmt.Errorf("directive owner: %w", err)
	}
	if owner != signer {
		return nil, errors.New("the grant is not signed by the owner it names")
	}
	if *d.ExpiresAt < 0 || *d.IssuedAt <= 0 || *d.BaseVersion < 0 {
		return nil, errors.New("directive: invalid version or timestamps")
	}
	if d.Checkpoint != nil {
		if _, err := eip712.ExactHex(d.Checkpoint.Hash, "0x", 32); err != nil {
			return nil, fmt.Errorf("directive checkpoint hash: %w", err)
		}
	}
	if d.Operator == nil {
		return nil, ErrRevoked
	}
	operator, err := eip712.Address(*d.Operator)
	if err != nil {
		return nil, fmt.Errorf("directive operator: %w", err)
	}

	g := &Grant{Version: w.Version, Domain: d.Domain, Owner: owner, Operator: operator, ExpiresAt: *d.ExpiresAt, IssuedAt: *d.IssuedAt}
	listed := map[string]bool{}
	for _, p := range perms {
		listed[p] = true
	}
	for _, p := range Permissions {
		if listed[p] {
			g.Permissions = append(g.Permissions, p)
			delete(listed, p)
		}
	}
	for _, p := range perms {
		if listed[p] {
			g.Unknown = append(g.Unknown, p)
			delete(listed, p)
		}
	}
	return g, nil
}

func (g *Grant) Permits(signer, liveOwner common.Address, permission string, now time.Time) error {
	switch {
	case g == nil:
		return ErrNoGrant
	case signer != g.Operator:
		return ErrNotOperator
	case liveOwner != g.Owner:
		return ErrPreviousOwner
	case g.ExpiresAt != 0 && g.ExpiresAt <= now.Unix():
		return ErrExpired
	case !g.Has(permission):
		return fmt.Errorf("%w %q", ErrNotPermitted, permission)
	}
	return nil
}

func (g *Grant) Has(permission string) bool {
	if g == nil {
		return false
	}
	for _, p := range g.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

func (g *Grant) OperatorAddress() common.Address {
	if g == nil {
		return common.Address{}
	}
	return g.Operator
}

func (g *Grant) String() string {
	if g == nil {
		return "no operator grant"
	}
	perms := "nothing"
	if len(g.Permissions) > 0 {
		perms = strings.Join(g.Permissions, ",")
	}
	until := "no time limit"
	if g.ExpiresAt != 0 {
		until = "until " + time.Unix(g.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}
	s := fmt.Sprintf("operator %s (grant v%d, %s): %s, %s", g.Operator.Hex(), g.Version, g.Domain, perms, until)
	if len(g.Unknown) > 0 {
		s += "; not known here: " + strings.Join(g.Unknown, ",")
	}
	return s
}

func personalDigest(msg []byte) []byte {
	return crypto.Keccak256([]byte("\x19Ethereum Signed Message:\n"+strconv.Itoa(len(msg))), msg)
}

func sameSeal(a, b string) bool {
	da, ea := eip712.ExactHex(strings.TrimPrefix(strings.ToLower(a), "0x"), "", 32)
	db, eb := eip712.ExactHex(strings.TrimPrefix(strings.ToLower(b), "0x"), "", 32)
	return ea == nil && eb == nil && bytes.Equal(da, db)
}

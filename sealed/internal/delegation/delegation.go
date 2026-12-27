package delegation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/eip712"
)

const (
	DomainName    = "AgenticID.Delegation"
	DomainVersion = "1"
	KindSession   = "session"
	KindOperator  = "operator"
)

const MaxSessionSeconds int64 = 604800

const MaxIssuedFutureSeconds int64 = 300

const MaxAgents = 64

const TimestampMax int64 = 9007199254740991

var Permissions = []string{"start", "stop", "status", "session", "logs", "settings", "credentials", "merge"}

var SessionPreset = []string{"status", "session", "logs", "settings", "credentials", "merge", "start", "stop"}

var OperatorAllowed = []string{"start", "stop", "status", "session", "logs", "settings", "merge"}

var SealedTags = map[string]string{
	"0GSealAuth":           "session",
	"0GSealClaim":          "session",
	"0GSealClear":          "session",
	"0GSealCompact":        "session",
	"0GSealRestart":        "session",
	"0GSealSettings":       "settings",
	"0GSealCredentials":    "credentials",
	"0GSealCredAudit":      "credentials",
	"0GSealCredBrowser":    "credentials",
	"0GSealCredDisconnect": "credentials",
	"0GSealCredLogin":      "credentials",
	"0GSealCredPending":    "credentials",
	"0GSealCredDecide":     "credentials",
	"0GSealLog":            "logs",
	"0GSealSignatures":     "logs",
	"0GSealMerge":          "merge",
}

func TagPermission(tag string) (permission string, ok bool) {
	permission, ok = SealedTags[tag]
	return permission, ok
}

var SealedSignatures = map[string]string{
	"CredentialSet": "owner",
	"Approval":      "credentials",
}

var recordTypeHash = crypto.Keccak256Hash([]byte(
	"Delegation(address owner,address holder,string kind,bytes32[] agents,string[] permissions,uint64 expiresAt,uint64 issuedAt,bytes32 id)"))

type Domain struct {
	ChainID  uint64
	Contract common.Address
}

func (d Domain) separator() common.Hash {
	return eip712.DomainSeparator(DomainName, DomainVersion, d.ChainID, d.Contract)
}

type Record struct {
	Owner       common.Address
	Holder      common.Address
	Kind        string
	Agents      []common.Hash
	Permissions []string
	ExpiresAt   int64
	IssuedAt    int64
	ID          common.Hash
}

type wire struct {
	Owner       string   `json:"owner"`
	Holder      string   `json:"holder"`
	Kind        string   `json:"kind"`
	Agents      []string `json:"agents"`
	Permissions []string `json:"permissions"`
	ExpiresAt   *int64   `json:"expires_at"`
	IssuedAt    *int64   `json:"issued_at"`
	ID          string   `json:"id"`
}

var recordFields = []string{"owner", "holder", "kind", "agents", "permissions", "expires_at", "issued_at", "id"}

const MaxRecordBytes = 8 << 10

func Parse(raw []byte) (*Record, error) {
	if len(raw) > MaxRecordBytes {
		return nil, errors.New("delegation record: over 8 KiB")
	}
	fields, err := strictFields(raw)
	if err != nil {
		return nil, err
	}
	var w wire
	if err := json.Unmarshal(fields, &w); err != nil {
		return nil, fmt.Errorf("delegation record: %w", err)
	}
	return fromWire(w)
}

func strictFields(raw []byte) (json.RawMessage, error) {
	if err := refuseOddRawStrings(raw); err != nil {
		return nil, err
	}
	if err := refuseDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&fields); err != nil {
		return nil, fmt.Errorf("delegation record: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("delegation record: trailing data after the JSON object")
	}
	if len(fields) != len(recordFields) {
		return nil, errors.New("delegation record: every field must be present, no more, no less")
	}
	for _, name := range recordFields {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("delegation record: %s must be present", name)
		}
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func refuseDuplicateKeys(raw []byte) error {
	type frame struct {
		object    bool
		expectKey bool
		seen      map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var stack []frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("delegation record: %w", err)
		}
		switch token := tok.(type) {
		case json.Number:
			if !plainDecimalInteger(token.String()) {
				return fmt.Errorf("delegation record: number %s is not a plain decimal integer", token.String())
			}
			if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
				stack[len(stack)-1].expectKey = true
			}
		case json.Delim:
			switch token {
			case '{':
				stack = append(stack, frame{object: true, expectKey: true, seen: map[string]bool{}})
			case '[':
				stack = append(stack, frame{})
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("delegation record: unbalanced JSON")
				}
				stack = stack[:len(stack)-1]
				if len(stack) > 0 {
					if top := &stack[len(stack)-1]; top.object && !top.expectKey {
						top.expectKey = true
					}
				}
			}
		case string:
			if len(stack) > 0 && stack[len(stack)-1].object {
				top := &stack[len(stack)-1]
				if top.expectKey {
					if top.seen[token] {
						return fmt.Errorf("delegation record: key %q repeated", token)
					}
					top.seen[token] = true
				}
				top.expectKey = !top.expectKey
			}
		default:
			if tok == nil && len(stack) > 0 && !stack[len(stack)-1].object {
				return errors.New("delegation record: a string array holds null")
			}
			if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
				stack[len(stack)-1].expectKey = true
			}
		}
	}
	if len(stack) != 0 {
		return errors.New("delegation record: unbalanced JSON")
	}
	return nil
}

func refuseOddRawStrings(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("delegation record: the bytes are not UTF-8")
	}
	return refuseLoneSurrogateEscape(raw)
}

func refuseLoneSurrogateEscape(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			i++
			continue
		}
		if c == '"' {
			inString = false
			i++
			continue
		}
		if c != '\\' {
			i++
			continue
		}
		if i+1 >= len(raw) {
			return errors.New("delegation record: an escape runs off the end")
		}
		if raw[i+1] != 'u' {
			i += 2
			continue
		}
		if i+6 > len(raw) {
			return errors.New("delegation record: an escape runs off the end")
		}
		cp, ok := hex4(raw[i+2 : i+6])
		if !ok {
			return errors.New("delegation record: an escape runs off the end")
		}
		if cp >= 0xd800 && cp <= 0xdbff {
			if i+12 <= len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
				if low, ok := hex4(raw[i+8 : i+12]); ok && low >= 0xdc00 && low <= 0xdfff {
					i += 12
					continue
				}
			}
			return errors.New("delegation record: a lone surrogate escape")
		}
		if cp >= 0xdc00 && cp <= 0xdfff {
			return errors.New("delegation record: a lone surrogate escape")
		}
		i += 6
	}
	if inString {
		return errors.New("delegation record: a string runs off the end")
	}
	return nil
}

func hex4(b []byte) (int, bool) {
	v := 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			v = v*16 + int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v*16 + int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = v*16 + int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func plainDecimalInteger(literal string) bool {
	if literal == "0" {
		return true
	}
	digits := strings.TrimPrefix(literal, "-")
	if digits == "" || digits[0] == '0' {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

func fromWire(w wire) (*Record, error) {
	if len(w.Agents) > MaxAgents {
		return nil, fmt.Errorf("delegation record agents: more than %d listed", MaxAgents)
	}
	if w.ExpiresAt == nil || w.IssuedAt == nil {
		return nil, errors.New("delegation record: expires_at and issued_at are required")
	}
	owner, err := exactAddress(w.Owner)
	if err != nil {
		return nil, errors.New("delegation record owner is not an address")
	}
	holder, err := exactAddress(w.Holder)
	if err != nil {
		return nil, errors.New("delegation record holder is not an address")
	}
	id, err := exactHash(w.ID)
	if err != nil {
		return nil, errors.New("delegation record id is not 32-byte hex")
	}
	agents := make([]common.Hash, 0, len(w.Agents))
	seen := make(map[common.Hash]struct{}, len(w.Agents))
	for _, a := range w.Agents {
		h, err := exactHash(a)
		if err != nil {
			return nil, errors.New("delegation record agents: not 32-byte hex")
		}
		if _, listed := seen[h]; listed {
			return nil, errors.New("delegation record agents: one agent listed twice")
		}
		seen[h] = struct{}{}
		agents = append(agents, h)
	}
	if *w.ExpiresAt < 0 || *w.IssuedAt <= 0 || *w.ExpiresAt > TimestampMax || *w.IssuedAt > TimestampMax {
		return nil, errors.New("delegation record: invalid timestamps")
	}
	return &Record{
		Owner:       owner,
		Holder:      holder,
		Kind:        w.Kind,
		Agents:      agents,
		Permissions: w.Permissions,
		ExpiresAt:   *w.ExpiresAt,
		IssuedAt:    *w.IssuedAt,
		ID:          id,
	}, nil
}

func exactAddress(value string) (common.Address, error) {
	raw, err := eip712.ExactHex(value, "0x", 20)
	if err != nil {
		return common.Address{}, err
	}
	return common.BytesToAddress(raw), nil
}

func exactHash(value string) (common.Hash, error) {
	raw, err := eip712.ExactHex(value, "0x", 32)
	if err != nil {
		return common.Hash{}, err
	}
	return common.BytesToHash(raw), nil
}

func (r *Record) Digest(d Domain) (common.Hash, error) {
	if r == nil {
		return common.Hash{}, errors.New("nil delegation record")
	}
	agentBytes := make([]byte, 0, 32*len(r.Agents))
	for _, a := range r.Agents {
		agentBytes = append(agentBytes, a[:]...)
	}
	permBytes := make([]byte, 0, 32*len(r.Permissions))
	for _, p := range r.Permissions {
		h := crypto.Keccak256Hash([]byte(p))
		permBytes = append(permBytes, h[:]...)
	}
	if r.ExpiresAt < 0 || r.IssuedAt <= 0 {
		return common.Hash{}, errors.New("delegation record: invalid timestamps")
	}
	structHash := crypto.Keccak256Hash(
		recordTypeHash[:],
		common.LeftPadBytes(r.Owner[:], 32),
		common.LeftPadBytes(r.Holder[:], 32),
		crypto.Keccak256([]byte(r.Kind)),
		crypto.Keccak256(agentBytes),
		crypto.Keccak256(permBytes),
		eip712.Uint64(uint64(r.ExpiresAt)),
		eip712.Uint64(uint64(r.IssuedAt)),
		r.ID[:],
	)
	return eip712.Digest(d.separator(), structHash), nil
}

type Verdict int

const (
	VerdictAllow Verdict = iota
	VerdictMalformedRecord
	VerdictNotOwnerSigned
	VerdictHolderIsAgentSeal
	VerdictUnknownKind
	VerdictEmptyAgentsOperator
	VerdictAgentOutOfScope
	VerdictUnknownPermission
	VerdictOutsideSessionPreset
	VerdictOutsideOperatorSet
	VerdictSessionExpiresBeyondSevenDays
	VerdictIssuedInFuture
	VerdictOwnerNotLiveOwner
	VerdictIssuedBeforeOwner
	VerdictSignerNotHolder
	VerdictExpired
	VerdictRevoked
	VerdictMissingPermission
	VerdictSessionRecordRequired
)

func (v Verdict) String() string {
	switch v {
	case VerdictAllow:
		return "allow"
	case VerdictMalformedRecord:
		return "malformed_record"
	case VerdictNotOwnerSigned:
		return "not_owner_signed"
	case VerdictHolderIsAgentSeal:
		return "holder_is_agent_seal"
	case VerdictUnknownKind:
		return "unknown_kind"
	case VerdictEmptyAgentsOperator:
		return "empty_agents_operator"
	case VerdictAgentOutOfScope:
		return "agent_out_of_scope"
	case VerdictUnknownPermission:
		return "unknown_permission"
	case VerdictOutsideSessionPreset:
		return "outside_session_preset"
	case VerdictOutsideOperatorSet:
		return "outside_operator_set"
	case VerdictSessionExpiresBeyondSevenDays:
		return "session_expires_beyond_seven_days"
	case VerdictIssuedInFuture:
		return "issued_in_future"
	case VerdictOwnerNotLiveOwner:
		return "owner_not_live_owner"
	case VerdictIssuedBeforeOwner:
		return "issued_before_owner"
	case VerdictSignerNotHolder:
		return "signer_not_holder"
	case VerdictExpired:
		return "expired"
	case VerdictRevoked:
		return "revoked"
	case VerdictMissingPermission:
		return "missing_permission"
	case VerdictSessionRecordRequired:
		return "session_record_required"
	}
	return "unknown"
}

func VerifySignature(
	r *Record,
	signature []byte,
	d Domain,
) Verdict {
	if r == nil {
		return VerdictMalformedRecord
	}
	digest, err := r.Digest(d)
	if err != nil {
		return VerdictMalformedRecord
	}
	if eip712.HighS(signature) {
		return VerdictNotOwnerSigned
	}
	signer0, err := eip712.Recover(digest, signature)
	if err != nil {
		return VerdictNotOwnerSigned
	}
	if signer0 != r.Owner {
		return VerdictNotOwnerSigned
	}
	return VerdictAllow
}

func CheckRules(
	r *Record,
	signer common.Address,
	sealID string,
	agentSeal common.Address,
	liveOwner common.Address,
	ownerSince int64,
	permission string,
	now time.Time,
	revoked func(id string) bool,
) Verdict {
	if r == nil {
		return VerdictMalformedRecord
	}
	if r.Holder == agentSeal {
		return VerdictHolderIsAgentSeal
	}
	if r.Kind != KindSession && r.Kind != KindOperator {
		return VerdictUnknownKind
	}
	if r.Kind == KindOperator && len(r.Agents) == 0 {
		return VerdictEmptyAgentsOperator
	}
	if len(r.Agents) > 0 {
		target, err := exactHash(sealID)
		if err != nil {
			return VerdictAgentOutOfScope
		}
		inScope := false
		for _, a := range r.Agents {
			if a == target {
				inScope = true
				break
			}
		}
		if !inScope {
			return VerdictAgentOutOfScope
		}
	}
	for _, p := range r.Permissions {
		if !lists(Permissions, p) {
			return VerdictUnknownPermission
		}
	}
	if !lists(Permissions, permission) {
		return VerdictUnknownPermission
	}
	if r.Kind == KindSession {
		for _, p := range r.Permissions {
			if !lists(SessionPreset, p) {
				return VerdictOutsideSessionPreset
			}
		}
	}
	if r.Kind == KindOperator {
		for _, p := range r.Permissions {
			if !lists(OperatorAllowed, p) {
				return VerdictOutsideOperatorSet
			}
		}
	}
	if r.Kind == KindSession && (r.ExpiresAt == 0 || r.IssuedAt > math.MaxInt64-MaxSessionSeconds || r.ExpiresAt > r.IssuedAt+MaxSessionSeconds) {
		return VerdictSessionExpiresBeyondSevenDays
	}
	if r.IssuedAt > now.Unix()+MaxIssuedFutureSeconds {
		return VerdictIssuedInFuture
	}
	if r.Owner != liveOwner {
		return VerdictOwnerNotLiveOwner
	}
	if r.IssuedAt < ownerSince {
		return VerdictIssuedBeforeOwner
	}
	if signer != r.Holder {
		return VerdictSignerNotHolder
	}
	if r.ExpiresAt != 0 && r.ExpiresAt <= now.Unix() {
		return VerdictExpired
	}
	if revoked != nil && revoked(r.ID.Hex()) {
		return VerdictRevoked
	}
	for _, p := range r.Permissions {
		if p == permission {
			return VerdictAllow
		}
	}
	return VerdictMissingPermission
}

func Check(
	r *Record,
	signature []byte,
	d Domain,
	signer common.Address,
	sealID string,
	agentSeal common.Address,
	liveOwner common.Address,
	ownerSince int64,
	permission string,
	now time.Time,
	revoked func(id string) bool,
) Verdict {
	if v := VerifySignature(r, signature, d); v != VerdictAllow {
		return v
	}
	return CheckRules(r, signer, sealID, agentSeal, liveOwner, ownerSince, permission, now, revoked)
}

func lists(set []string, name string) bool {
	for _, p := range set {
		if p == name {
			return true
		}
	}
	return false
}

// Package credentials loads the credential sets of the agent's holders
// into sealed and serves them: entries go to the credential proxy
// (internal/credproxy), the harness reaches them through two unix sockets,
// and each holder manages its own through /_seal/credentials* on :8080.
//
// A holder is the live owner, or the operator the boot's grant names with
// credentials. Each signs its own EIP-712 CredentialSet. It lists each
// entry's definition hash; each definition carries the keccak of its value's
// ciphertext; each ciphertext is sealed to this agent's agentSeal key and
// names the holder, the seal and the chain inside. One signature therefore
// covers every entry and value of a holder, and a value cannot be swapped,
// moved to another agent or holder, or kept by a later owner.
package credentials

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	eciesgo "github.com/ecies/go/v2"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/credproxy"
	"seal-verify/internal/eip712"
	"seal-verify/internal/opgrant"
)

// Domain constants of the owner's EIP-712 signatures.
const (
	DomainName    = "AgentDNA Credentials"
	DomainVersion = "1"
)

var (
	setTypeHash = crypto.Keccak256Hash([]byte(
		"CredentialSet(bytes32 sealId,uint64 ownerEpoch,uint64 version,Entry[] entries)Entry(string name,bytes32 defHash)"))
	entryTypeHash    = crypto.Keccak256Hash([]byte("Entry(string name,bytes32 defHash)"))
	approvalTypeHash = crypto.Keccak256Hash([]byte(
		"Approval(bytes32 sealId,bytes32 bootId,bytes32 authReqId,bytes32 requestDigest,uint64 expiresAt)"))
)

// Domain is what every owner signature is bound to.
type Domain struct {
	ChainID  uint64
	Contract common.Address // AgenticID
}

func (d Domain) separator() common.Hash {
	return eip712.DomainSeparator(DomainName, DomainVersion, d.ChainID, d.Contract)
}

// SetEntry is one line of a CredentialSet.
type SetEntry struct {
	Name    string `json:"name"`
	DefHash string `json:"def_hash"`
}

// CredentialSet is the object the owner signs.
type CredentialSet struct {
	SealID     string     `json:"seal_id"`
	OwnerEpoch uint64     `json:"owner_epoch"`
	Version    uint64     `json:"version"`
	Entries    []SetEntry `json:"entries"`
}

// Digest is the EIP-712 digest of s under d.
func (s CredentialSet) Digest(d Domain) (common.Hash, error) {
	seal, err := hash32(s.SealID)
	if err != nil {
		return common.Hash{}, fmt.Errorf("seal_id: %w", err)
	}
	var entryHashes []byte
	for _, e := range s.Entries {
		dh, err := hash32(e.DefHash)
		if err != nil {
			return common.Hash{}, fmt.Errorf("entry %q def_hash: %w", e.Name, err)
		}
		h := crypto.Keccak256(entryTypeHash[:], crypto.Keccak256([]byte(e.Name)), dh[:])
		entryHashes = append(entryHashes, h...)
	}
	structHash := crypto.Keccak256Hash(setTypeHash[:], seal[:], eip712.Uint64(s.OwnerEpoch), eip712.Uint64(s.Version),
		crypto.Keccak256(entryHashes))
	return eip712.Digest(d.separator(), structHash), nil
}

// Approval is the owner's one-time consent to one pending request.
type Approval struct {
	SealID        string `json:"seal_id"`
	BootID        string `json:"boot_id"`
	AuthReqID     string `json:"auth_req_id"`
	RequestDigest string `json:"request_digest"`
	ExpiresAt     uint64 `json:"expires_at"`
}

// Digest is the EIP-712 digest of a under d.
func (a Approval) Digest(d Domain) (common.Hash, error) {
	var words [4]common.Hash
	for i, v := range []string{a.SealID, a.BootID, a.AuthReqID, a.RequestDigest} {
		h, err := hash32(v)
		if err != nil {
			return common.Hash{}, fmt.Errorf("approval field %d: %w", i, err)
		}
		words[i] = h
	}
	structHash := crypto.Keccak256Hash(approvalTypeHash[:], words[0][:], words[1][:], words[2][:], words[3][:], eip712.Uint64(a.ExpiresAt))
	return eip712.Digest(d.separator(), structHash), nil
}

// Recover returns the address that signed digest.
func Recover(digest common.Hash, sigHex string) (common.Address, error) {
	sig, err := eip712.DecodeSignature(sigHex)
	if err != nil {
		return common.Address{}, err
	}
	return eip712.Recover(digest, sig)
}

// TokenTake is one value a token request keeps from the response.
type TokenTake struct {
	Field          string               `json:"field"`
	Name           string               `json:"name"`
	Hosts          []string             `json:"hosts"`
	Positions      []credproxy.Position `json:"positions"`
	ExpiresInField string               `json:"expires_in_field,omitempty"`
}

// TokenRequest is the template sealed follows to call a token endpoint
// (RFC 6749 §3.2) with an entry's value.
type TokenRequest struct {
	URL       string            `json:"url"`
	Encoding  string            `json:"encoding"` // "form" or "json"
	Fields    map[string]string `json:"fields"`
	BasicAuth *struct {
		UsernameEntry string `json:"username_entry"`
		PasswordEntry string `json:"password_entry"`
	} `json:"basic_auth,omitempty"`
	Params      []string    `json:"params,omitempty"`
	Take        []TokenTake `json:"take"`
	RotateField string      `json:"rotate_field,omitempty"`
}

// Definition is one entry as the owner defined it.
type Definition struct {
	V            int                  `json:"v"`
	Name         string               `json:"name"`
	Hosts        []string             `json:"hosts"`
	Positions    []credproxy.Position `json:"positions"`
	Use          credproxy.Use        `json:"use"`
	ValueHash    string               `json:"value_hash"`
	Description  string               `json:"description,omitempty"`
	ExpiresAt    int64                `json:"expires_at,omitempty"`
	AllowReveal  bool                 `json:"allow_reveal,omitempty"`
	Writeback    bool                 `json:"writeback,omitempty"`
	TokenRequest *TokenRequest        `json:"token_request,omitempty"`
	Signer       *credproxy.Signer    `json:"signer,omitempty"`
	MCP          *MCPSpec             `json:"mcp,omitempty"`
	Inference    *InferenceSpec       `json:"inference,omitempty"`
	Browser      *BrowserSpec         `json:"browser,omitempty"`

	holder common.Address
}

func (d *Definition) Holder() common.Address { return d.holder }

func sameEntry(cur, def *Definition) bool {
	return cur != nil && def != nil && cur.holder == def.holder && cur.Binding() == def.Binding()
}

func holderKey(a common.Address) string { return strings.ToLower(a.Hex()) }

// valuePlaintext is what a value's ciphertext holds.
type valuePlaintext struct {
	V       int    `json:"v"`
	Type    string `json:"type"`
	Owner   string `json:"owner"`
	SealID  string `json:"seal_id"`
	ChainID uint64 `json:"chain_id"`
	Name    string `json:"name"`
	Value   string `json:"value"`
}

// Writeback is a value sealed itself obtained (a rotated refresh token, or a
// login) and stored at the attestor, signed by agentSeal. It is bound to what
// the value stands for (Definition.Binding), so it stays valid while the
// owner edits the rest of the definition and ends when the owner gives the
// entry a new value or a different login.
type Writeback struct {
	Ciphertext string `json:"ciphertext"`
	Binding    string `json:"binding"`
	BootID     string `json:"boot_id"`
	Signature  string `json:"signature"`
}

// WritebackMessage is what agentSeal signs (keccak256, no EIP-191 prefix).
// The sign socket offers no raw-hash signing, so the harness cannot forge it.
func WritebackMessage(sealID string, holder common.Address, name, binding, bootID string, ciphertext []byte) []byte {
	return []byte(fmt.Sprintf("CredentialWriteback.v3:%s:%s:%s:%s:%s:%s",
		strings.ToLower(sealID), holderKey(holder), name, binding, bootID, crypto.Keccak256Hash(ciphertext).Hex()))
}

func legacyWritebackMessage(sealID, name, binding, bootID string, ciphertext []byte) []byte {
	return []byte(fmt.Sprintf("CredentialWriteback.v2:%s:%s:%s:%s:%s",
		strings.ToLower(sealID), name, binding, bootID, crypto.Keccak256Hash(ciphertext).Hex()))
}

// Binding names what a value sealed obtains for this entry stands for: the
// owner's value (its hash), for a login entry the login itself (server,
// client and scopes), and for a web login its sites. A value sealed obtained
// outlives a new definition with the same binding, so editing a
// description, hosts or allow_reveal keeps a rotation or a login.
func (d *Definition) Binding() string {
	if b := d.Browser; b != nil {
		return browserBinding(b)
	}
	if m := d.MCP; m != nil {
		return "mcp:" + crypto.Keccak256Hash([]byte(strings.Join([]string{
			"mcp", m.URL, m.ClientID, m.ClientSecretEntry, strings.Join(m.Scopes, " "), strings.ToLower(d.ValueHash)}, "\n"))).Hex()
	}
	return "value:" + strings.ToLower(d.ValueHash)
}

// Document is a signed set with its definitions, values and writebacks, as
// the owner posts it and the attestor hands it over at boot.
type Document struct {
	Set        CredentialSet        `json:"set"`
	Signature  string               `json:"signature"`
	Defs       map[string]string    `json:"defs"`   // name → base64 definition bytes
	Values     map[string]string    `json:"values"` // name → base64 ciphertext
	Writebacks map[string]Writeback `json:"writebacks,omitempty"`
}

// Opened is a verified document.
type Opened struct {
	Set      CredentialSet
	Mark     Mark // the set's place in order, with its digest
	Defs     map[string]*Definition
	Values   map[string][]byte
	Skipped  map[string]string // name → why the entry was left out
	Holder   common.Address
	Operator bool
}

func (d Document) Signer(dom Domain) (common.Address, error) {
	digest, err := d.Set.Digest(dom)
	if err != nil {
		return common.Address{}, err
	}
	signer, err := Recover(digest, d.Signature)
	if err != nil {
		return common.Address{}, fmt.Errorf("credential set signature: %w", err)
	}
	return signer, nil
}

// Check is what verifying a document needs from its environment.
type Check struct {
	Domain        Domain
	SealID        string
	Owner         common.Address // the live on-chain owner
	AgentSeal     common.Address
	AgentSealPriv []byte
	// Min is the newest set this agent loaded: a document older by
	// (owner epoch, version) is refused (anti-rollback). A new ownership's
	// first set is newer than every set of the one before.
	Min Mark
	// OwnerEpoch, when non-zero, must equal the set's.
	OwnerEpoch uint64
	Grant      *opgrant.Grant
	Now        time.Time
}

// Mark orders credential sets: by owner epoch, then by version.
type Mark struct {
	Epoch   uint64 `json:"epoch"`
	Version uint64 `json:"version"`
	// Digest is the set's EIP-712 digest (hex): of two sets the owner signed
	// at one place in the order (one the attestor refused, say), only the
	// one loaded first is taken.
	Digest string `json:"digest,omitempty"`
}

// Less reports whether m is older than o.
func (m Mark) Less(o Mark) bool {
	return m.Epoch < o.Epoch || m.Epoch == o.Epoch && m.Version < o.Version
}

// Same reports whether m and o are at one place in the order.
func (m Mark) Same(o Mark) bool { return m.Epoch == o.Epoch && m.Version == o.Version }

// Newer reports whether m should replace o as the newest loaded: it is
// later, or it is at o's place and o's digest is not known.
func (m Mark) Newer(o Mark) bool { return o.Less(m) || o.Same(m) && o.Digest == "" && m.Digest != "" }

// MarkOf is the set's place in that order.
func MarkOf(s CredentialSet) Mark { return Mark{Epoch: s.OwnerEpoch, Version: s.Version} }

// Errors returned by Open.
var (
	ErrWrongSigner = errors.New("not signed by the agent's current owner, nor by its operator holding the permission")
	ErrNotPusher   = errors.New("the credential set is not signed by who pushed it: each holder pushes only its own set")
	ErrNotHolder   = errors.New("this entry is another holder's: only the holder of an entry decides on it")
	ErrWrongSeal   = errors.New("the credential set is for another agent")
	ErrStale       = errors.New("the credential set is older than one this agent already loaded")
	ErrForked      = fmt.Errorf("%w: another set of the same version was loaded", ErrStale)
	ErrWrongEpoch  = errors.New("the credential set was signed for an earlier ownership of this agent")
)

// Open verifies doc and decrypts its values. A document whose signature,
// seal, version or epoch is wrong is refused whole; an entry whose
// definition or value does not check out is skipped and named in Skipped.
func Open(doc Document, c Check) (*Opened, error) {
	if !strings.EqualFold(doc.Set.SealID, c.SealID) {
		return nil, ErrWrongSeal
	}
	if MarkOf(doc.Set).Less(c.Min) {
		return nil, ErrStale
	}
	if c.OwnerEpoch != 0 && doc.Set.OwnerEpoch != c.OwnerEpoch {
		return nil, ErrWrongEpoch
	}
	digest, err := doc.Set.Digest(c.Domain)
	if err != nil {
		return nil, err
	}
	signer, err := Recover(digest, doc.Signature)
	if err != nil {
		return nil, fmt.Errorf("credential set signature: %w", err)
	}
	if err := c.holds(signer); err != nil {
		return nil, err
	}
	at := MarkOf(doc.Set)
	at.Digest = digest.Hex()
	if at.Same(c.Min) && c.Min.Digest != "" && !strings.EqualFold(at.Digest, c.Min.Digest) {
		return nil, ErrForked
	}
	out := &Opened{Set: doc.Set, Mark: at, Holder: signer, Operator: signer != c.Owner, Defs: map[string]*Definition{}, Values: map[string][]byte{}, Skipped: map[string]string{}}
	seen := map[string]bool{}
	for _, e := range doc.Set.Entries {
		if seen[e.Name] {
			return nil, fmt.Errorf("credential %q listed twice", e.Name)
		}
		seen[e.Name] = true
		def, value, why := openEntry(doc, e, signer, c)
		if why != "" {
			out.Skipped[e.Name] = why
			continue
		}
		out.Defs[e.Name] = def
		out.Values[e.Name] = value
	}
	return out, nil
}

func (c Check) holds(signer common.Address) error {
	if signer == c.Owner {
		return nil
	}
	if c.AgentSeal != (common.Address{}) && signer == c.AgentSeal {
		return ErrWrongSigner
	}
	now := c.Now
	if now.IsZero() {
		now = time.Now()
	}
	if err := c.Grant.Permits(signer, c.Owner, opgrant.CredentialSetPermission, now); err != nil {
		if errors.Is(err, opgrant.ErrNotOperator) || errors.Is(err, opgrant.ErrNoGrant) {
			return ErrWrongSigner
		}
		return fmt.Errorf("%w: %v", ErrWrongSigner, err)
	}
	return nil
}

func openEntry(doc Document, e SetEntry, holder common.Address, c Check) (*Definition, []byte, string) {
	raw, err := base64.StdEncoding.DecodeString(doc.Defs[e.Name])
	if err != nil || len(raw) == 0 {
		return nil, nil, "definition missing"
	}
	if !strings.EqualFold(crypto.Keccak256Hash(raw).Hex(), e.DefHash) {
		return nil, nil, "definition does not match the signed hash"
	}
	var def Definition
	if err := json.Unmarshal(raw, &def); err != nil || def.V != 1 || def.Name != e.Name {
		return nil, nil, "definition is not valid"
	}
	def.holder = holder
	if holder != c.Owner && def.Browser != nil {
		return nil, nil, "a web login is the owner's: the agent has one browser"
	}
	if holder != c.Owner && def.TokenRequest != nil {
		for _, t := range def.TokenRequest.Take {
			if t.Name != "" {
				return nil, nil, "a token request in an operator's set takes no custom names: its tokens are derived:<entry>.<field>"
			}
		}
	}
	if !credproxy.ValidName(def.Name) || strings.HasPrefix(def.Name, "derived:") || strings.HasPrefix(def.Name, "sealed:") {
		return nil, nil, "name is not valid for an owner entry"
	}
	if def.MCP != nil && def.TokenRequest != nil {
		// A login entry's value is its login state; a template would send it.
		return nil, nil, "a login entry has no token request template"
	}
	if def.Browser != nil {
		// A web login: the agent's browser's, never the proxy's.
		if err := checkBrowserEntry(&def); err != nil {
			return nil, nil, err.Error()
		}
		ct, err := chooseCiphertext(doc, &def, holder, c)
		if err != nil {
			return nil, nil, err.Error()
		}
		if ct == nil { // not logged in yet
			return &def, nil, ""
		}
		value, err := openValue(ct, def.Name, holder, c)
		if err != nil {
			return nil, nil, err.Error()
		}
		// A disconnect written back, or a login saved for other sites,
		// leaves it waiting for a login.
		if st, ok := parseBrowserState(value); !ok || checkBrowserState(def.Browser.Sites, st.State) != nil {
			return &def, nil, ""
		}
		return &def, value, ""
	}
	if def.Inference != nil {
		// A model key: sealed's own for the framework, never the proxy's.
		ct, err := chooseCiphertext(doc, &def, holder, c)
		if err != nil {
			return nil, nil, err.Error()
		}
		value, err := openValue(ct, def.Name, holder, c)
		if err != nil {
			return nil, nil, err.Error()
		}
		if err := checkModelEntry(&def, value); err != nil {
			return nil, nil, err.Error()
		}
		return &def, value, ""
	}
	ct, err := chooseCiphertext(doc, &def, holder, c)
	if err != nil {
		return nil, nil, err.Error()
	}
	if ct == nil { // a login entry with no value yet
		// Checked as it will be served once the login is done, so a login
		// cannot bring in an entry the proxy refuses.
		if err := def.Entry([]byte("login-pending")).Validate(); err != nil {
			return nil, nil, err.Error()
		}
		return &def, nil, ""
	}
	value, err := openValue(ct, def.Name, holder, c)
	if err != nil {
		return nil, nil, err.Error()
	}
	if _, ok := parseMCPState(value); def.MCP != nil && !ok {
		// A login entry holds a login or nothing: a disconnect written back
		// leaves it waiting for a login.
		if err := def.Entry([]byte("login-pending")).Validate(); err != nil {
			return nil, nil, err.Error()
		}
		return &def, nil, ""
	}
	// An entry the proxy cannot serve is left out here, with its reason,
	// rather than failing the whole set where the proxy loads it.
	if err := def.Entry(value).Validate(); err != nil {
		return nil, nil, err.Error()
	}
	if isWallet(&def) {
		// The agent signing as its own owner could approve its own requests
		// and push credential sets; signing as the operator, it could do
		// whatever the operator's grant lists.
		if addr, err := WalletAddress(value); err == nil && addr == c.Owner {
			return nil, nil, "a wallet entry may not hold the owner's own key"
		} else if err == nil && c.Grant != nil && addr == c.Grant.Operator {
			return nil, nil, "a wallet entry may not hold the operator's own key"
		}
	}
	return &def, value, ""
}

func isWallet(d *Definition) bool {
	return d.Use == credproxy.UseSign && d.Signer != nil && d.Signer.Method == credproxy.SignWallet
}

// WalletAddress is the address of a wallet entry's key.
func WalletAddress(value []byte) (common.Address, error) {
	k, err := credproxy.WalletKey(value)
	if err != nil {
		return common.Address{}, err
	}
	key, err := crypto.ToECDSA(k)
	if err != nil {
		return common.Address{}, err
	}
	return crypto.PubkeyToAddress(key.PublicKey), nil
}

// chooseCiphertext prefers a valid writeback (a rotated or logged-in value
// sealed stored for what this definition binds) over the owner's value.
func chooseCiphertext(doc Document, def *Definition, holder common.Address, c Check) ([]byte, error) {
	if wb, ok := doc.Writebacks[def.Name]; ok && def.Writeback && wb.Binding == def.Binding() {
		ct, err := base64.StdEncoding.DecodeString(wb.Ciphertext)
		if err == nil {
			msgs := [][]byte{WritebackMessage(c.SealID, holder, def.Name, wb.Binding, wb.BootID, ct)}
			if holder == c.Owner {
				msgs = append(msgs, legacyWritebackMessage(c.SealID, def.Name, wb.Binding, wb.BootID, ct))
			}
			if sig, derr := hexSig(wb.Signature); derr == nil {
				for _, msg := range msgs {
					if pub, perr := crypto.SigToPub(crypto.Keccak256(msg), sig); perr == nil && crypto.PubkeyToAddress(*pub) == c.AgentSeal {
						return ct, nil
					}
				}
			}
		}
	}
	if def.ValueHash == "" {
		if def.MCP != nil || def.Browser != nil {
			return nil, nil
		}
		return nil, errors.New("definition has no value hash")
	}
	ct, err := base64.StdEncoding.DecodeString(doc.Values[def.Name])
	if err != nil || len(ct) == 0 {
		return nil, errors.New("value missing")
	}
	if !strings.EqualFold(crypto.Keccak256Hash(ct).Hex(), def.ValueHash) {
		return nil, errors.New("value does not match the signed hash")
	}
	return ct, nil
}

func openValue(ct []byte, name string, holder common.Address, c Check) ([]byte, error) {
	pt, err := eciesgo.Decrypt(eciesgo.NewPrivateKeyFromBytes(c.AgentSealPriv), ct)
	if err != nil {
		return nil, errors.New("value is not sealed to this agent")
	}
	var p valuePlaintext
	if err := json.Unmarshal(pt, &p); err != nil || p.V != 1 || p.Type != "credential" {
		return nil, errors.New("value is not a credential")
	}
	if !strings.EqualFold(p.SealID, c.SealID) || p.ChainID != c.Domain.ChainID || p.Name != name {
		return nil, errors.New("value is bound to another agent or entry")
	}
	if !common.IsHexAddress(p.Owner) || common.HexToAddress(p.Owner) != holder {
		return nil, errors.New("value was sealed for a different holder")
	}
	return []byte(p.Value), nil
}

// SealValue encrypts value for the agent whose public key is pub, in the
// format openValue reads. sealed uses it for writebacks; the SDK mirrors it.
func SealValue(pub *eciesgo.PublicKey, owner common.Address, sealID string, chainID uint64, name string, value []byte) ([]byte, error) {
	pt, err := valuePlaintextJSON(owner, sealID, chainID, name, value)
	if err != nil {
		return nil, err
	}
	return eciesgo.Encrypt(pub, pt)
}

// valuePlaintextJSON is the plaintext SealValue seals. Without HTML escaping:
// a value full of "&", "<" or ">" would grow six times over in it, and every
// writeback rides each /provision answer (writebackBudget).
func valuePlaintextJSON(owner common.Address, sealID string, chainID uint64, name string, value []byte) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(valuePlaintext{V: 1, Type: "credential", Owner: owner.Hex(), SealID: strings.ToLower(sealID), ChainID: chainID, Name: name, Value: string(value)}); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// sealedLen is the length of a writeback's ciphertext as it is sent
// (base64 of SealValue's ECIES output: a 65-byte key, a 16-byte nonce and a
// 16-byte tag around the plaintext).
func sealedLen(owner common.Address, sealID string, chainID uint64, name string, value []byte) int {
	pt, err := valuePlaintextJSON(owner, sealID, chainID, name, value)
	if err != nil {
		return 0
	}
	return base64.StdEncoding.EncodedLen(len(pt) + 65 + 16 + 16)
}

// Entry converts a definition and its value into a proxy entry.
func (d *Definition) Entry(value []byte) *credproxy.Entry {
	var loginExpiry int64
	if d.MCP != nil {
		// A login entry serves its access token, never the stored state.
		if st, ok := parseMCPState(value); ok {
			value, loginExpiry = []byte(st.AccessToken), st.ExpiresAt
		}
	}
	e := &credproxy.Entry{
		Name:      d.Name,
		Group:     holderKey(d.holder),
		Hosts:     append([]string(nil), d.Hosts...),
		Positions: append([]credproxy.Position(nil), d.Positions...),
		Use:       d.Use,
		Signer:    d.Signer,
		Value:     value,
	}
	if d.ExpiresAt > 0 {
		e.ExpiresAt = time.Unix(d.ExpiresAt, 0)
	}
	if loginExpiry > 0 && (e.ExpiresAt.IsZero() || loginExpiry < d.ExpiresAt) {
		e.ExpiresAt = time.Unix(loginExpiry, 0)
	}
	return e
}

func hash32(s string) (common.Hash, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if err != nil || len(b) != 32 {
		return common.Hash{}, fmt.Errorf("want 32 bytes of hex, got %q", s)
	}
	return common.BytesToHash(b), nil
}

func hexSig(s string) ([]byte, error) {
	sig, err := eip712.DecodeSignature(s)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

package uploader

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"seal-verify/internal/chain"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/logger"
)

type File struct {
	Account string `json:"account"`
	Hash    string `json:"hash"`
	Size    int    `json:"size"`
}

type Commit struct {
	AgentID    *big.Int
	Base       []chain.IntelligentData
	Block      uint64
	Entries    []chain.IntelligentData
	SealedKeys [][]byte
	Files      []File
	Loose      []File
	Again      []Mark
	Last       bool
}

type Standing struct {
	Room Room
	Wait time.Duration
	Open bool
}

func VersionOf(entries []chain.IntelligentData) string {
	all := make([]byte, 0, 32*len(entries))
	for _, e := range entries {
		all = append(all, e.DataHash[:]...)
	}
	return "0x" + hex.EncodeToString(crypto.Keccak256(all))
}

type Committer interface {
	Ask(ctx context.Context, agentID *big.Int, last bool, left string) (Standing, error)
	Commit(ctx context.Context, c Commit) (Room, error)
	NoMore(ctx context.Context, agentID *big.Int, word LastWord, left string) error
}

var (
	ErrUnsettled = errors.New("the attestor may still send this commit")
	ErrTaken     = errors.New("it has taken it")
	ErrStale     = errors.New("stale_commit: the chain moved on since it was read")
)

const (
	Running      = "commit_running"
	commitFailed = "uploader.Apply: commit: "
	mostLoose    = 2000
	mostNamed    = 8
)

type Later struct {
	After time.Duration
	Why   string
}

func (l *Later) Error() string { return fmt.Sprintf("%s; again in %s", l.Why, l.After) }

type Mark struct {
	Hash string `json:"hash"`
	Mark int64  `json:"mark"`
}

type Deleted struct {
	Gone  []Mark
	Going []string
}

func (d *Deleted) Error() string {
	return fmt.Sprintf("files_gone: of the files that this save names %d are deleted and %d about to be", len(d.Gone), len(d.Going))
}

func (u *Uploader) lose(d *Deleted) {
	told := slices.Clone(d.Gone)
	for _, name := range d.Going {
		told = append(told, Mark{Hash: name})
	}
	for _, m := range told {
		if hash, err := hashOf(m.Hash); err == nil {
			u.deleted[hash] = m.Mark
			u.home.Lost(hash)
		}
	}
}

func (u *Uploader) uploadedAgain(files []File) (again []Mark) {
	for _, f := range files {
		if hash, err := hashOf(f.Hash); err == nil && u.deleted[hash] != 0 {
			again = append(again, Mark{Hash: f.Hash, Mark: u.deleted[hash]})
		}
	}
	return again
}

type Closed struct{ Code, Text string }

func (c *Closed) Error() string { return c.Text }

type Answered struct {
	Err   error
	Over  bool
	Taken bool
}

func (a *Answered) Error() string { return a.Err.Error() }

func (a *Answered) Unwrap() error { return a.Err }

func (u *Uploader) SetCommitter(c Committer) { u.committer = c }

func (u *Uploader) ThroughAttestor() bool { return u.committer != nil }

func (u *Uploader) Unsettled() bool { return u.unsettled.Load() }

func (u *Uploader) HeldBack() bool { return u.heldBack.Load() }

func (u *Uploader) SetLeft(words string) { u.left = words }

type LastWord struct {
	Stored map[string][]string `json:"stored"`
}

type MadeFrom struct {
	Content string `json:"content"`
	Entries string `json:"entries"`
}

func EntriesNamed(hashes map[string]string) string {
	entries := make([]string, 0, len(hashes))
	for role, hash := range hashes {
		entries = append(entries, role+"="+hash)
	}
	slices.Sort(entries)
	return strings.Join(entries, ",")
}

func (u *Uploader) WasMadeFrom(roles map[string]MadeFrom) { u.madeFrom = roles }

func (u *Uploader) LastWord(disk map[string][]byte) LastWord {
	word := LastWord{Stored: map[string][]string{}}
	for _, r := range u.adapter.Roles() {
		under := []string{}
		if plaintext, read := disk[r.Name]; read {
			content := sha256Hex(plaintext)
			if content == sha256Hex(u.adapter.Defaults(r.Name)) {
				under = append(under, "")
			}
			if made, ok := u.madeFrom[r.Name]; ok && content == made.Content {
				under = append(under, made.Entries)
			}
			known := u.versions[r.Name]
			for i, v := range slices.Backward(known) {
				isAsSeenLast := i == len(known)-1 && content == v.contentHash
				if len(under) < mostNamed && (isAsSeenLast || content == v.onChain) {
					under = append(under, v.dataHash)
				}
			}
		}
		word.Stored[r.Name] = under
	}
	return word
}

func (w LastWord) NotIn(onChain map[string]string) (roles []string) {
	for role, under := range w.Stored {
		if !slices.ContainsFunc(under, func(one string) bool { return one == onChain[role] || areAll(one, onChain) }) {
			roles = append(roles, role)
		}
	}
	slices.Sort(roles)
	return roles
}

func areAll(entries string, onChain map[string]string) bool {
	for _, one := range strings.Split(entries, ",") {
		if role, hash, named := strings.Cut(one, "="); !named || onChain[role] != hash {
			return false
		}
	}
	return true
}

func (u *Uploader) NoMore(ctx context.Context, word LastWord) error {
	if u.committer == nil {
		return nil
	}
	return u.committer.NoMore(ctx, u.tokenID, word, u.left)
}

func (u *Uploader) Doubts() int {
	if u.home == nil {
		return 0
	}
	return u.home.Doubts()
}

type handedIn struct {
	commit   Commit
	taken    bool
	outcomes []outcome
	doubts   int
	record   *keptRecord
}

func (h *handedIn) changes() map[string]Version {
	changes := make(map[string]Version, len(h.outcomes))
	for _, o := range h.outcomes {
		changes[o.role] = o.version()
	}
	return changes
}

func (u *Uploader) mustTell() bool { return u.committer != nil && (u.untold || u.aside) }

func (u *Uploader) readFrom() uint64 {
	if c, ok := u.chain.(interface{ Floor() uint64 }); ok {
		return c.Floor()
	}
	return 0
}

func (u *Uploader) ask(ctx context.Context, last bool) (Standing, error) {
	s, err := u.committer.Ask(ctx, u.tokenID, last, u.left)
	if s.Room.Max > 0 {
		u.room = s.Room
	}
	if err != nil {
		return s, fmt.Errorf("%s%w", commitFailed, err)
	}
	return s, nil
}

func (u *Uploader) mayHandIn(ctx context.Context, last bool) (open bool, err error) {
	s, err := u.ask(ctx, last)
	if err == nil && s.Wait > 0 {
		u.heldBack.Store(true)
		err = fmt.Errorf("%s%w", commitFailed, &Later{After: s.Wait, Why: "commit_pace"})
	}
	return s.Open, err
}

func (u *Uploader) handIn(ctx context.Context, h *handedIn) error {
	c := &h.commit
	if u.committer != nil {
		var err error
		if c.Files, c.Loose, err = u.filesOf(ctx, c.Entries, c.SealedKeys); err != nil {
			return fmt.Errorf("uploader.Apply: the files of the commit: %w", err)
		}
		c.Again = u.uploadedAgain(slices.Concat(c.Files, c.Loose))
	}
	if u.handingIn != nil {
		u.handingIn(h.changes())
	}
	if u.committer == nil {
		if _, err := u.chain.Update(ctx, u.tokenID, c.Entries, c.SealedKeys, u.agentSealPriv); err != nil {
			u.noteOpen()
			return fmt.Errorf("uploader.Apply: chain.Update: %w", err)
		}
		u.landed(h)
		return nil
	}
	err := u.send(ctx, h.commit)
	switch {
	case err == nil:
		u.landed(h)
	case errors.Is(err, ErrUnsettled):
		u.nowTaken(h, err)
		u.setOpen(h)
	default:
		u.noteOpen()
	}
	return err
}

func (u *Uploader) send(ctx context.Context, c Commit) error {
	room, err := u.committer.Commit(ctx, c)
	if room.Max > 0 {
		u.room = room
	}
	if err != nil {
		var answered *Answered
		if errors.As(err, &answered) && answered.Taken {
			u.told(c)
		}
		return fmt.Errorf("%s%w", commitFailed, err)
	}
	return nil
}

func (u *Uploader) told(c Commit) {
	for _, f := range slices.Concat(c.Files, c.Loose) {
		if hash, err := hashOf(f.Hash); err == nil {
			delete(u.loose, hash)
		}
	}
	for _, m := range c.Again {
		if hash, err := hashOf(m.Hash); err == nil {
			delete(u.deleted, hash)
		}
	}
}

func (u *Uploader) setOpen(h *handedIn) {
	u.open = h
	u.noteOpen()
}

func (u *Uploader) nowTaken(h *handedIn, err error) {
	if errors.Is(err, ErrTaken) {
		h.taken, u.earlier = true, false
	}
}

func (u *Uploader) noteOpen() {
	open := u.open != nil || u.earlier || u.aside
	u.unsettled.Store(open)
	if u.onOpen != nil {
		u.onOpen(open)
	}
}

func (u *Uploader) earlierIsOver(ctx context.Context) (bool, error) {
	if !u.earlier || u.committer == nil {
		return u.earlier, nil
	}
	s, err := u.ask(ctx, false)
	var later *Later
	if s.Open || errors.As(err, &later) {
		return false, nil
	}
	return err == nil, err
}

func (u *Uploader) forgetEarlier() {
	u.earlier = false
	u.noteOpen()
}

func (u *Uploader) settle(ctx context.Context) error {
	h := u.open
	err := u.send(ctx, h.commit)
	if err == nil {
		logger.Logf("uploader.Apply: the commit handed in before went through")
		u.landed(h)
		return nil
	}
	u.nowTaken(h, err)
	var answered *Answered
	if !errors.As(err, &answered) || !answered.Over {
		return err
	}
	logger.Logf("uploader.Apply: the commit handed in before did not go through: %v", err)
	u.setOpen(nil)
	var refused *dataplane.Refused
	if errors.Is(err, ErrStale) || errors.As(err, &refused) {
		return nil
	}
	return err
}

func (u *Uploader) landed(h *handedIn) {
	u.untold, u.aside, u.earlier = false, false, false
	u.setOpen(nil)
	u.heldBack.Store(false)
	u.told(h.commit)
	u.keepRecord(h.record)
	if anyOnV2(h.commit.Entries) {
		u.allIsHere(h.doubts)
	}
	u.keepManifestsOf(h.commit.Entries)
	u.keepLists(h.commit.Entries)
	u.pending.reset()
	for _, o := range h.outcomes {
		u.record(o)
	}
}

func (u *Uploader) filesOf(ctx context.Context, entries []chain.IntelligentData, sealedKeys [][]byte) (files, loose []File, err error) {
	files, seen := []File{}, map[string]bool{}
	add := func(account, hash string, size int) {
		if id := account + "\x00" + hash; !seen[id] {
			seen[id] = true
			files = append(files, File{Account: account, Hash: hash, Size: size})
		}
	}
	for i := range entries {
		e := &entries[i]
		p := pointerOf(e.DataDescription)
		if !p.V2() {
			continue
		}
		role := roleOf(e.DataDescription)
		account, err := u.accountOf(ctx, e.DataHash)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", role, err)
		}
		add(account, "0x"+hex.EncodeToString(e.DataHash[:]), p.Size)
		children, err := u.childrenOf(ctx, e, sealedKeys[i])
		if err != nil {
			return nil, nil, err
		}
		for _, c := range children {
			add(account, c.RootHash, c.Size)
		}
	}
	for hash, size := range u.loose {
		if name := "0x" + hex.EncodeToString(hash[:]); !seen[u.home.Account()+"\x00"+name] {
			loose = append(loose, File{Account: u.home.Account(), Hash: name, Size: int(size)})
		}
	}
	slices.SortFunc(loose, func(a, b File) int { return strings.Compare(a.Hash, b.Hash) })
	return files, loose[:min(len(loose), mostLoose)], nil
}

func (u *Uploader) accountOf(ctx context.Context, hash [32]byte) (string, error) {
	if u.home == nil {
		return "", errors.New("on 0G Storage v2, and this boot has no storage account")
	}
	if account, ok := u.home.Served(hash); ok {
		return account, nil
	}
	held, err := u.atHome(ctx, hash)
	switch {
	case err != nil:
		return "", err
	case held:
		return u.home.Account(), nil
	default:
		return "", errors.New("its file is in no storage account of this agent")
	}
}

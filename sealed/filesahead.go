package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"seal-verify/internal/attestorhttp"
	"seal-verify/internal/dataplane"
	"seal-verify/internal/report"
)

const (
	filesAheadBytes = 32 << 20
	fileHeadBytes   = 4 << 10
)

var (
	filesAheadQuiet  = 3 * time.Second
	filesAheadWithin = 30 * time.Second
)

var errQuiet = errors.New("the attestor went quiet")

func filesMessage(seal, token string) string {
	return fmt.Sprintf("AgentFiles.v1:%s:%x", seal, sha256.Sum256([]byte(token)))
}

func filesFrom(attestorURL, sealID, token string, agentSealPriv []byte) dataplane.Ahead {
	return func(ctx context.Context, take func(dataplane.FileAhead)) error {
		seal := "0x" + strings.ToLower(strings.TrimPrefix(sealID, "0x"))
		sig, err := report.SealSignature(agentSealPriv, filesMessage(seal, token))
		if err != nil {
			return err
		}
		body, err := json.Marshal(map[string]string{"seal_id": seal, "status_binding": token, "agent_seal_signature": sig})
		if err != nil {
			return err
		}
		client, err := attestorhttp.Client(attestorURL)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, filesAheadWithin)
		defer cancel()
		ctx, giveUp := context.WithCancelCause(ctx)
		defer giveUp(nil)
		quiet := time.AfterFunc(filesAheadQuiet, func() { giveUp(errQuiet) })
		defer quiet.Stop()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(attestorURL, "/")+"/agent/files", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return causeOf(ctx, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			said, _ := io.ReadAll(io.LimitReader(resp.Body, fileHeadBytes))
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, attestorhttp.Excerpt(said))
		}
		return causeOf(ctx, readFiles(heard{resp.Body, quiet}, filesAheadBytes, take))
	}
}

func causeOf(ctx context.Context, err error) error {
	if err != nil && errors.Is(context.Cause(ctx), errQuiet) {
		return errQuiet
	}
	return err
}

type heard struct {
	io.Reader
	quiet *time.Timer
}

func (h heard) Read(p []byte) (int, error) {
	n, err := h.Reader.Read(p)
	if n > 0 {
		h.quiet.Reset(filesAheadQuiet)
	}
	return n, err
}

func readFiles(r io.Reader, most int64, take func(dataplane.FileAhead)) error {
	in := bufio.NewReaderSize(r, fileHeadBytes)
	for {
		line, err := in.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("the name of a file: %w", err)
		}
		var head struct {
			Hash    string `json:"hash"`
			Account string `json:"account"`
			Size    int64  `json:"size"`
			Chunk   int64  `json:"chunk_size"`
		}
		if err := json.Unmarshal(line, &head); err != nil {
			return errors.New("the name of a file cannot be read")
		}
		hash, err := hex.DecodeString(strings.TrimPrefix(head.Hash, "0x"))
		if err != nil || len(hash) != 32 {
			return errors.New("a file without a hash")
		}
		if head.Size < 0 || head.Size > most {
			return fmt.Errorf("a file of %d bytes, more than the %d still taken", head.Size, most)
		}
		most -= head.Size
		file := dataplane.FileAhead{Hash: [32]byte(hash), Account: head.Account, Chunk: head.Chunk, Body: make([]byte, head.Size)}
		if _, err := io.ReadFull(in, file.Body); err != nil {
			return fmt.Errorf("a file broke off: %w", err)
		}
		take(file)
	}
}

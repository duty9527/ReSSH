package openssh

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
)

const (
	// EnvAskpassMode activates the self-executing SSH_ASKPASS client mode before GUI startup.
	EnvAskpassMode = "SSH_CONTINUE_ASKPASS_MODE"
	// EnvAskpassSock holds the per-attempt Unix domain socket path for askpass IPC.
	EnvAskpassSock = "SSH_CONTINUE_ASKPASS_SOCK"
	// EnvAskpassToken holds the per-attempt 32-byte random hex token for askpass IPC.
	EnvAskpassToken = "SSH_CONTINUE_ASKPASS_TOKEN"
)

type askpassIPCReq struct {
	Token      string `json:"token"`
	Prompt     string `json:"prompt"`
	PromptType string `json:"prompt_type"`
}

type askpassIPCResp struct {
	OK       bool   `json:"ok"`
	Canceled bool   `json:"canceled,omitempty"`
	Error    string `json:"error,omitempty"`
	Output   string `json:"output,omitempty"`
	HasLine  bool   `json:"has_line,omitempty"`
}

type askpassServer struct {
	srvCtx    context.Context
	srvCancel context.CancelFunc
	hostAlias string
	prompter  core.AuthPrompter
	creds     core.CredStore
	nowFn     func() time.Time

	tempDir  string
	sockPath string
	token    string
	listener net.Listener

	promptMu     sync.Mutex
	triedCreds   map[core.CredKind]bool
	userCanceled atomic.Bool
	closed       atomic.Bool
	wg           sync.WaitGroup
}

func startAskpassServer(
	ctx context.Context,
	hostAlias string,
	prompter core.AuthPrompter,
	creds core.CredStore,
	nowFn func() time.Time,
) (*askpassServer, error) {
	var rawTok [32]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, fmt.Errorf("generate askpass token: %w", err)
	}
	token := hex.EncodeToString(rawTok[:])

	tempDir, err := createShortTempDir("sc-ap-*")
	if err != nil {
		return nil, fmt.Errorf("create askpass temp dir: %w", err)
	}
	if err := os.Chmod(tempDir, 0o700); err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("chmod askpass temp dir: %w", err)
	}

	sockPath := filepath.Join(tempDir, "s")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("listen askpass unix socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(tempDir)
		return nil, fmt.Errorf("chmod askpass socket: %w", err)
	}

	if nowFn == nil {
		nowFn = time.Now
	}

	srvCtx, srvCancel := context.WithCancel(ctx)

	srv := &askpassServer{
		srvCtx:     srvCtx,
		srvCancel:  srvCancel,
		hostAlias:  hostAlias,
		prompter:   prompter,
		creds:      creds,
		nowFn:      nowFn,
		tempDir:    tempDir,
		sockPath:   sockPath,
		token:      token,
		listener:   ln,
		triedCreds: make(map[core.CredKind]bool),
	}

	srv.wg.Add(1)
	go srv.acceptLoop()
	return srv, nil
}

func createShortTempDir(pattern string) (string, error) {
	// Prefer /tmp on Unix so the socket path stays ~23 bytes, well below macOS's 104-byte sun_path limit.
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
			if dir, err := os.MkdirTemp("/tmp", pattern); err == nil {
				return dir, nil
			}
		}
	}
	return os.MkdirTemp("", pattern)
}

func (s *askpassServer) Close() {
	if s.closed.Swap(true) {
		return
	}
	if s.srvCancel != nil {
		s.srvCancel()
	}
	_ = s.listener.Close()
	s.wg.Wait()
	_ = os.RemoveAll(s.tempDir)
}

func (s *askpassServer) WasUserCanceled() bool {
	return s.userCanceled.Load()
}

func (s *askpassServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *askpassServer) handleConn(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(io.LimitReader(conn, 64*1024))
	line, err := reader.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var req askpassIPCReq
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeAskpassResp(conn, askpassIPCResp{OK: false, Error: "invalid request"})
		return
	}

	if len(req.Token) != len(s.token) ||
		subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.token)) != 1 {
		_ = writeAskpassResp(conn, askpassIPCResp{OK: false, Error: "unauthorized"})
		return
	}

	resp := s.processPrompt(req)
	_ = writeAskpassResp(conn, resp)
}

func (s *askpassServer) processPrompt(req askpassIPCReq) askpassIPCResp {
	s.promptMu.Lock()
	defer s.promptMu.Unlock()

	kind := ClassifyPrompt(req.Prompt, req.PromptType)

	switch kind {
	case core.AuthNotice:
		url := ExtractSSOURL(req.Prompt)
		if s.prompter != nil {
			s.prompter.Notify(s.hostAlias, core.AuthNotice, req.Prompt, url)
		}
		return askpassIPCResp{OK: true, HasLine: false}

	case core.AuthHostKeyConfirm:
		if s.prompter == nil {
			return askpassIPCResp{OK: false, Canceled: true, Error: "no prompter available"}
		}
		ans, err := s.prompter.Prompt(s.srvCtx, core.AuthRequest{
			HostAlias: s.hostAlias,
			Prompt:    req.Prompt,
			Kind:      core.AuthHostKeyConfirm,
			Echo:      true,
			AllowSave: false,
		})
		if err != nil || !ans.Approved {
			if !s.closed.Load() && (err == nil || errors.Is(err, context.Canceled)) {
				s.userCanceled.Store(true)
			}
			return askpassIPCResp{OK: false, Canceled: true}
		}
		return askpassIPCResp{OK: true, HasLine: true, Output: "yes"}

	case core.AuthPassphrase:
		if s.creds != nil && !s.triedCreds[core.CredPassphrase] {
			s.triedCreds[core.CredPassphrase] = true
			if saved, ok, err := s.creds.Get(s.hostAlias, core.CredPassphrase); err == nil && ok && saved != "" {
				return askpassIPCResp{OK: true, HasLine: true, Output: saved}
			}
		}
		return s.promptSecret(req.Prompt, core.AuthPassphrase, false, true, core.CredPassphrase)

	case core.AuthOTP:
		if s.creds != nil && !s.triedCreds[core.CredTOTPSecret] {
			s.triedCreds[core.CredTOTPSecret] = true
			if secret, ok, err := s.creds.Get(s.hostAlias, core.CredTOTPSecret); err == nil && ok && secret != "" {
				if code, genErr := cred.GenerateTOTP(secret, s.nowFn()); genErr == nil {
					return askpassIPCResp{OK: true, HasLine: true, Output: code}
				}
			}
		}
		return s.promptSecret(req.Prompt, core.AuthOTP, true, false, "")

	case core.AuthPassword:
		if s.creds != nil && !s.triedCreds[core.CredPassword] {
			s.triedCreds[core.CredPassword] = true
			if saved, ok, err := s.creds.Get(s.hostAlias, core.CredPassword); err == nil && ok && saved != "" {
				return askpassIPCResp{OK: true, HasLine: true, Output: saved}
			}
		}
		return s.promptSecret(req.Prompt, core.AuthPassword, false, true, core.CredPassword)

	default:
		return s.promptSecret(req.Prompt, core.AuthKeyboardInteractive, false, false, "")
	}
}

func (s *askpassServer) promptSecret(
	promptText string,
	kind core.AuthKind,
	echo bool,
	allowSave bool,
	saveKind core.CredKind,
) askpassIPCResp {
	if s.prompter == nil {
		return askpassIPCResp{OK: false, Canceled: true, Error: "no prompter available"}
	}
	canSave := allowSave && s.creds != nil && saveKind != ""
	ans, err := s.prompter.Prompt(s.srvCtx, core.AuthRequest{
		HostAlias:   s.hostAlias,
		Prompt:      promptText,
		Kind:        kind,
		Echo:        echo,
		AllowSave:   canSave,
		SaveKeyHint: saveKind,
	})
	if err != nil || !ans.Approved {
		if !s.closed.Load() && (err == nil || errors.Is(err, context.Canceled)) {
			s.userCanceled.Store(true)
		}
		return askpassIPCResp{OK: false, Canceled: true}
	}
	if ans.Remember && canSave && ans.Value != "" {
		_ = s.creds.Set(s.hostAlias, saveKind, ans.Value)
	}
	return askpassIPCResp{OK: true, HasLine: true, Output: ans.Value}
}

func writeAskpassResp(w io.Writer, resp askpassIPCResp) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// RunAskpassClient runs the child-side SSH_ASKPASS IPC client and returns a process exit code.
// cmd/ssh-continue invokes this early in main() before starting the GUI when
// SSH_CONTINUE_ASKPASS_MODE=1.
func RunAskpassClient(args []string) int {
	return runAskpassClientWithIO(args, os.Getenv, os.Stdout)
}

func runAskpassClientWithIO(
	args []string,
	getenv func(string) string,
	stdout io.Writer,
) int {
	sock := strings.TrimSpace(getenv(EnvAskpassSock))
	token := strings.TrimSpace(getenv(EnvAskpassToken))
	if sock == "" || token == "" {
		return 1
	}

	promptText := strings.Join(args, " ")
	promptType := getenv("SSH_ASKPASS_PROMPT")

	conn, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return 1
	}
	defer conn.Close()

	reqBytes, err := json.Marshal(askpassIPCReq{
		Token:      token,
		Prompt:     promptText,
		PromptType: promptType,
	})
	if err != nil {
		return 1
	}
	reqBytes = append(reqBytes, '\n')

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(reqBytes); err != nil {
		return 1
	}
	_ = conn.SetWriteDeadline(time.Time{})

	reader := bufio.NewReader(io.LimitReader(conn, 64*1024))
	respLine, err := reader.ReadBytes('\n')
	if err != nil && len(respLine) == 0 {
		return 1
	}

	var resp askpassIPCResp
	if err := json.Unmarshal(respLine, &resp); err != nil {
		return 1
	}
	if !resp.OK || resp.Canceled {
		return 1
	}
	if resp.HasLine {
		_, _ = fmt.Fprintln(stdout, resp.Output)
	}
	return 0
}

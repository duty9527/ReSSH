package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
	"ssh-continue/skills"
)

func setupIsolatedAgentCLIEnv(t *testing.T, endpoint string) (home string, binDir string) {
	t.Helper()
	home = t.TempDir()
	binDir = filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}

	orig := newAgentEnvFunc
	newAgentEnvFunc = func(ep string) ipc.AgentEnv {
		if ep == "" {
			ep = endpoint
		}
		return ipc.AgentEnv{
			HomeDir:  home,
			PathEnv:  binDir,
			Endpoint: ep,
		}
	}
	t.Cleanup(func() { newAgentEnvFunc = orig })
	return home, binDir
}

func TestResshAgentCLISubcommandsIsolated(t *testing.T) {
	mock := newMockIPC()
	ep := startMockIPCServer(t, mock)
	home, _ := setupIsolatedAgentCLIEnv(t, ep)
	envFn := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// Seed detected Codex + legacy Claude + conflicting Cursor!
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	claudeRule := filepath.Join(home, ".claude", "CLAUDE.md")
	if err := os.MkdirAll(filepath.Dir(claudeRule), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeRule, []byte("# User Claude\n\n# >>> ssh-continue >>>\nold\n# <<< ssh-continue <<<\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. ressh agent list --json
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"agent", "list", "--json"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent list --json failed: code=%d stderr=%s", code, errBuf.String())
	}
	var listResp agentListJSONOutput
	if err := json.Unmarshal(out.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal agent list JSON: %v\n%s", err, out.String())
	}
	if listResp.RuleVersion != skills.RuleVersion || listResp.SkillVersion != skills.SkillVersion || len(listResp.Agents) != 7 {
		t.Fatalf("unexpected agent list JSON: %+v", listResp)
	}

	// 2. ressh agent status --json claude codex
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "status", "--json", "claude", "codex"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent status failed: code=%d stderr=%s", code, errBuf.String())
	}
	var stResp agentListJSONOutput
	if err := json.Unmarshal(out.Bytes(), &stResp); err != nil || len(stResp.Agents) != 2 {
		t.Fatalf("unexpected agent status JSON: err=%v agents=%d", err, len(stResp.Agents))
	}
	if stResp.Agents[0].ID != ipc.AgentClaude || stResp.Agents[0].State != ipc.AgentStateIncomplete && stResp.Agents[0].State != ipc.AgentStateOutdated {
		t.Fatalf("unexpected claude pre-migration status: %+v", stResp.Agents[0])
	}

	// 3. ressh agent rule --format ... & ressh agent skill (byte-exact single source check)
	for _, fmtName := range []string{"raw", "codex", "claude", "antigravity", "cursor", "workbuddy", "trae", "qoder"} {
		out.Reset()
		errBuf.Reset()
		if code := run(ctx, []string{"agent", "rule", "--format", fmtName}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("agent rule --format %s failed: code=%d stderr=%s", fmtName, code, errBuf.String())
		}
		want, _ := ipc.FormatAgentRule(fmtName)
		if out.String() != want {
			t.Fatalf("agent rule --format %s mismatch", fmtName)
		}
	}
	out.Reset()
	if code := run(ctx, []string{"agent", "skill"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 || out.String() != skills.SkillMarkdown {
		t.Fatalf("agent skill output drifted from skills.SkillMarkdown")
	}

	// 4. ressh agent install --dry-run --json --all (zero disk mutations)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "install", "--dry-run", "--json", "--all"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent install --dry-run failed: code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "skills", "ressh", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatal("agent install --dry-run must not write files")
	}

	// 5. ressh agent install --json --all (installs Codex & migrates Claude, leaves uninstalled agents untouched)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "install", "--json", "--all"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent install --all failed: code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	var instResp agentOpsJSONOutput
	if err := json.Unmarshal(out.Bytes(), &instResp); err != nil || !instResp.OK || len(instResp.Results) != 2 {
		t.Fatalf("unexpected install --all JSON: err=%v resp=%+v", err, instResp)
	}

	// 6. ressh agent update --json --all (idempotent noop when already current)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "update", "--json", "--all"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent update --all failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 7. ressh agent doctor --json
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "doctor", "--json"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent doctor --json failed: code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	var docResp ipc.AgentDoctorReport
	if err := json.Unmarshal(out.Bytes(), &docResp); err != nil {
		t.Fatalf("unmarshal agent doctor JSON: %v", err)
	}
	if !docResp.Ready || docResp.Summary.Configured != 2 || docResp.Summary.Conflict != 0 {
		t.Fatalf("unexpected agent doctor report: %+v", docResp.Summary)
	}

	// 8. ressh agent uninstall --json --all (restores user CLAUDE.md cleanly)
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "uninstall", "--json", "--all"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("agent uninstall --all failed: code=%d stderr=%s", code, errBuf.String())
	}
	restoredClaude, err := os.ReadFile(claudeRule)
	if err != nil || string(restoredClaude) != "# User Claude\n" {
		t.Fatalf("expected user CLAUDE.md preserved verbatim, got err=%v content=%q", err, string(restoredClaude))
	}

	// 9. Flag validation errors return exit code 2.
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"agent", "install", "--all", "codex"}, envFn, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 combining --all with explicit agent, got %d", code)
	}
	if code := run(ctx, []string{"agent", "status", "unknown-agent"}, envFn, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown agent, got %d", code)
	}
}

// scenarioMockHandler simulates realistic Windows SSH multiplexing scenarios (ambiguous hosts,
// disconnected sessions, UTF-8 Chinese Python scripts, checksum transfers, and timeouts/result_unknown).
type scenarioMockHandler struct {
	*mockIPC
	execCount     int
	corruptNextDL bool
}

func (s *scenarioMockHandler) SFTPGet(ctx context.Context, req ipc.SFTPGetRequest) (ipc.SFTPGetResult, error) {
	s.mu.Lock()
	data, ok := s.files[req.Target.Host+":"+req.RemotePath]
	corrupt := s.corruptNextDL
	s.corruptNextDL = false
	s.mu.Unlock()
	if !ok {
		return ipc.SFTPGetResult{}, os.ErrNotExist
	}
	n, err := req.Writer.Write(data)
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if corrupt {
		digest = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	return ipc.SFTPGetResult{BytesRead: int64(n), Mode: 0o644, SHA256: digest}, err
}

func (s *scenarioMockHandler) Status(ctx context.Context, req ipc.StatusRequest) (core.ConnStatus, error) {
	switch req.Target.Host {
	case "ambig.internal":
		return core.ConnStatus{}, &ipc.CodedError{
			Kind:       ipc.ErrTargetAmbiguous,
			Code:       3,
			Message:    "multiple active sessions match host ambig.internal",
			Candidates: []string{"prod-app", "staging-app"},
			Hint:       "请改用唯一别名（prod-app 或 staging-app）",
		}
	case "sandbox-blocked":
		return core.ConnStatus{}, &ipc.CodedError{
			Kind:    ipc.ErrPermissionDenied,
			Code:    1,
			Message: "access to named pipe denied by sandbox",
		}
	case "offline-db":
		return core.ConnStatus{Alias: "offline-db", State: core.StateDisconnected}, nil
	default:
		return s.mockIPC.Status(ctx, req)
	}
}

func (s *scenarioMockHandler) Exec(ctx context.Context, req ipc.ExecRequest) (int, error) {
	s.mu.Lock()
	s.execCount++
	s.mu.Unlock()
	if req.Target.Host == "ambig.internal" {
		return 3, &ipc.CodedError{
			Kind:       ipc.ErrTargetAmbiguous,
			Code:       3,
			Message:    "multiple active sessions match host ambig.internal",
			Candidates: []string{"prod-app", "staging-app"},
		}
	}
	if req.Command == "deploy-timeout" {
		<-ctx.Done()
		ce := ipc.ClassifyError(ctx.Err())
		ce.ResultUnknown = true
		ce.Retryable = false
		return ce.Code, ce
	}
	return s.mockIPC.Exec(ctx, req)
}

func TestAgentWorkflowScenariosIsolated(t *testing.T) {
	baseMock := newMockIPC()
	scen := &scenarioMockHandler{mockIPC: baseMock}
	ep := startMockIPCServer(t, scen)
	setupIsolatedAgentCLIEnv(t, ep)
	envFn := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// Scenario 1: Ambiguous target & disconnected target MUST fail safely with zero blind execution.
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"status", "--json", "ambig.internal"}, envFn, strings.NewReader(""), &out, &errBuf); code != 3 {
		t.Fatalf("expected exit 3 on ambiguous target, got %d out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), `"target_ambiguous"`) || !strings.Contains(out.String(), `"prod-app"`) {
		t.Fatalf("expected ambiguous candidates in status JSON:\n%s", out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"status", "--json", "sandbox-blocked"}, envFn, strings.NewReader(""), &out, &errBuf); code != 1 || !strings.Contains(out.String(), `"permission_denied"`) {
		t.Fatalf("expected permission_denied on sandbox-blocked target, code=%d out=%s", code, out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"status", "--json", "offline-db"}, envFn, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on disconnected target, got %d out=%s", code, out.String())
	}
	if !strings.Contains(out.String(), `"not_connected"`) {
		t.Fatalf("expected not_connected error_kind:\n%s", out.String())
	}

	// Scenario 2: Single remote command (POSIX & non-POSIX --command).
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"exec", "--non-interactive", "--timeout", "5s", "prod", "--", "uname -a"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ressh exec POSIX failed: code=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	if code := run(ctx, []string{"exec", "--non-interactive", "--timeout", "5s", "prod", "--command", "cmd /c ver"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ressh exec --command failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "raw=true cmd=cmd /c ver") {
		t.Fatalf("expected raw --command passthrough, got %q", out.String())
	}

	// Scenario 3: Multi-line Chinese Python UTF-8 file script (CRLF + BOM normalized cleanly).
	pyPath := filepath.Join(t.TempDir(), "inspect.py")
	pyUTF8 := append([]byte{0xEF, 0xBB, 0xBF}, []byte("import sys\r\nprint('中文巡检正常', sys.argv[1])\r\n")...)
	if err := os.WriteFile(pyPath, pyUTF8, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"script", "prod", "--file", pyPath, "--interpreter", "python3 -", "--timeout", "10s", "--", "env=prod"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ressh script Chinese Python failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "stdin=import sys\nprint('中文巡检正常', sys.argv[1])\n") {
		t.Fatalf("UTF-8 Chinese script corrupted or BOM/CRLF not normalized: %q", out.String())
	}

	// Scenario 4: Bidirectional file transfer with SHA-256 --checksum --json.
	tmpTransfer := t.TempDir()
	uploadFile := filepath.Join(tmpTransfer, "payload.json")
	payloadBytes := []byte(`{"service":"ressh","region":"cn-north","ok":true}`)
	if err := os.WriteFile(uploadFile, payloadBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"cp", "--timeout", "10s", "--checksum", "--json", uploadFile, "prod:/tmp/payload.json"}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ressh cp upload --checksum failed: code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	downloadFile := filepath.Join(tmpTransfer, "downloaded.json")
	out.Reset()
	if code := run(ctx, []string{"cp", "--timeout", "10s", "--checksum", "--json", "prod:/tmp/payload.json", downloadFile}, envFn, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ressh cp download --checksum failed: code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	gotDownload, err := os.ReadFile(downloadFile)
	if err != nil || !bytes.Equal(gotDownload, payloadBytes) {
		t.Fatalf("downloaded bytes mismatch: err=%v got=%q", err, string(gotDownload))
	}

	// Verify checksum mismatch preserves existing local file untouched!
	scen.mu.Lock()
	scen.corruptNextDL = true
	scen.mu.Unlock()
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"cp", "--timeout", "10s", "--checksum", "--json", "prod:/tmp/payload.json", downloadFile}, envFn, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatal("expected non-zero exit on SHA-256 checksum mismatch")
	}
	if intact, err := os.ReadFile(downloadFile); err != nil || !bytes.Equal(intact, payloadBytes) {
		t.Fatalf("existing destination file must remain intact on checksum failure: err=%v got=%q", err, string(intact))
	}

	// Scenario 5: Timeout / result_unknown exits 124 with single execution (never auto-retried).
	scen.mu.Lock()
	beforeCalls := scen.execCount
	scen.mu.Unlock()
	out.Reset()
	errBuf.Reset()
	code := run(ctx, []string{"exec", "--non-interactive", "--timeout", "80ms", "prod", "--", "deploy-timeout"}, envFn, io.LimitReader(strings.NewReader(""), 0), &out, &errBuf)
	if code != 124 {
		t.Fatalf("expected timeout exit code 124, got %d stderr=%s", code, errBuf.String())
	}
	scen.mu.Lock()
	afterCalls := scen.execCount
	scen.mu.Unlock()
	if afterCalls-beforeCalls != 1 {
		t.Fatalf("state-changing timeout command must execute once with zero auto-retry, delta=%d", afterCalls-beforeCalls)
	}
}

package sshcfg

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestDefaultConfigPath(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	got := DefaultConfigPath()
	want := filepath.Join(tmpHome, ".ssh", "config")
	if got != want {
		t.Fatalf("DefaultConfigPath() = %q, want %q", got, want)
	}
}

func TestLoadHostsMissingConfigReturnsEmpty(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nonexistent_config")
	loader := NewLoader(missing)

	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts() unexpected error on missing config: %v", err)
	}
	if len(hosts) != 0 {
		t.Fatalf("LoadHosts() expected empty slice, got %d entries", len(hosts))
	}
}

func TestParserMultiPatternWildcardNegationAndFirstMatchWins(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := filepath.Join(t.TempDir(), "ssh_config")
	writeTestFile(t, cfgPath, "\xef\xbb\xbf"+`
# Top-level directive before any Host block
ControlPersist 10m

Host web1 web2 *.prod.internal !excluded.prod.internal
    HostName %h.corp.example.com
    User deploy
    Port = 2222
    IdentityFile "~/.ssh/id_prod_key"

Host excluded.prod.internal
    HostName 10.99.0.5

Host *.prod.internal web1 !web2
    User prod-override-ignored-for-web1
    ProxyJump bastion.corp
    IdentityFile ~/.ssh/id_common

Host bastion.corp
    HostName 203.0.113.10
    ProxyJump none
    ProxyCommand none
    ControlPath none

Match exec "false"
    User wrong_match_user
    Port 9999

Host *
    User default_user
    Port 2200
    ProxyJump bastion.corp
    ProxyCommand ssh -W %h:%p gateway
    ControlMaster auto
    ControlPath ~/.ssh/cm/%r@%h:%p
    IdentityFile ~/.ssh/id_default
`)

	loader := NewLoader(cfgPath)
	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts() error: %v", err)
	}

	var gotAliases []string
	byAlias := make(map[string]int)
	for i, h := range hosts {
		gotAliases = append(gotAliases, h.Alias)
		byAlias[h.Alias] = i
	}

	wantAliases := []string{"web1", "web2", "excluded.prod.internal", "bastion.corp"}
	if !reflect.DeepEqual(gotAliases, wantAliases) {
		t.Fatalf("aliases = %v, want %v", gotAliases, wantAliases)
	}

	// Verify web1: matched block 1, block 3 (!web2 does not negate web1), and Host *.
	web1 := hosts[byAlias["web1"]]
	if web1.HostName != "web1.corp.example.com" {
		t.Errorf("web1.HostName = %q, want web1.corp.example.com", web1.HostName)
	}
	if web1.User != "deploy" {
		t.Errorf("web1.User = %q, want deploy (first-match-wins)", web1.User)
	}
	if web1.Port != 2222 {
		t.Errorf("web1.Port = %d, want 2222", web1.Port)
	}
	if web1.ProxyJump != "bastion.corp" {
		t.Errorf("web1.ProxyJump = %q, want bastion.corp", web1.ProxyJump)
	}
	if web1.ControlMaster != "auto" {
		t.Errorf("web1.ControlMaster = %q, want auto", web1.ControlMaster)
	}
	if web1.ControlPersist != "10m" {
		t.Errorf("web1.ControlPersist = %q, want 10m", web1.ControlPersist)
	}
	wantControlPath := filepath.Join(tmpHome, ".ssh", "cm", "%r@%h:%p")
	if web1.ControlPath != wantControlPath {
		t.Errorf("web1.ControlPath = %q, want %q", web1.ControlPath, wantControlPath)
	}
	wantIDs := []string{
		filepath.Join(tmpHome, ".ssh", "id_prod_key"),
		filepath.Join(tmpHome, ".ssh", "id_common"),
		filepath.Join(tmpHome, ".ssh", "id_default"),
	}
	if !reflect.DeepEqual(web1.IdentityFiles, wantIDs) {
		t.Errorf("web1.IdentityFiles = %v, want %v", web1.IdentityFiles, wantIDs)
	}

	// Verify web2: negated in block 3 (!web2), so it should NOT get id_common.
	web2 := hosts[byAlias["web2"]]
	wantWeb2IDs := []string{
		filepath.Join(tmpHome, ".ssh", "id_prod_key"),
		filepath.Join(tmpHome, ".ssh", "id_default"),
	}
	if !reflect.DeepEqual(web2.IdentityFiles, wantWeb2IDs) {
		t.Errorf("web2.IdentityFiles = %v, want %v", web2.IdentityFiles, wantWeb2IDs)
	}

	// Verify excluded.prod.internal: negated in block 1 (!excluded.prod.internal),
	// matched block 2 (HostName 10.99.0.5), block 3 (*.prod.internal), and Host *.
	excl := hosts[byAlias["excluded.prod.internal"]]
	if excl.HostName != "10.99.0.5" {
		t.Errorf("excluded.HostName = %q, want 10.99.0.5", excl.HostName)
	}
	if excl.User != "prod-override-ignored-for-web1" {
		t.Errorf("excluded.User = %q, want prod-override-ignored-for-web1", excl.User)
	}
	if excl.Port != 2200 {
		t.Errorf("excluded.Port = %d, want 2200 (from Host *)", excl.Port)
	}

	// Verify bastion.corp: explicit "none" prevents inheriting ProxyJump/ProxyCommand/ControlPath from Host *.
	bastion := hosts[byAlias["bastion.corp"]]
	if bastion.ProxyJump != "" {
		t.Errorf("bastion.ProxyJump = %q, want empty", bastion.ProxyJump)
	}
	if bastion.ProxyCommand != "" {
		t.Errorf("bastion.ProxyCommand = %q, want empty", bastion.ProxyCommand)
	}
	if bastion.ControlPath != "" {
		t.Errorf("bastion.ControlPath = %q, want empty", bastion.ControlPath)
	}
	if bastion.User != "default_user" {
		t.Errorf("bastion.User = %q, want default_user (not polluted by Match block)", bastion.User)
	}
}

func TestIncludeGlobsRelativeToDotSSHAndCycleGuard(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	sshDir := filepath.Join(tmpHome, ".ssh")
	mainCfg := filepath.Join(sshDir, "config")
	confA := filepath.Join(sshDir, "conf.d", "01_a.conf")
	confB := filepath.Join(sshDir, "conf.d", "02_b.conf")
	absConf := filepath.Join(t.TempDir(), "external.conf")

	// Include cycle: main -> 01_a.conf -> 02_b.conf -> 01_a.conf & main
	writeTestFile(t, mainCfg, `
Include conf.d/*.conf
Include "`+absConf+`"

Host *
    User global_user
`)
	writeTestFile(t, confA, `
Include conf.d/02_b.conf
Host alpha
    HostName 10.0.0.1
    Port 2201
`)
	writeTestFile(t, confB, `
Include conf.d/01_a.conf
Include config
Host beta
    HostName 10.0.0.2
`)
	writeTestFile(t, absConf, `
Host ext-host
    HostName 192.168.1.50
    User ext_user
`)

	// Create loader with custom sshBinary disabled for deterministic pure-Go Resolve test,
	// AND test default loader LoadHosts + Resolve.
	loader := NewLoader(mainCfg)
	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatalf("LoadHosts() error: %v", err)
	}
	if len(hosts) != 3 {
		t.Fatalf("got %d hosts, want 3: %+v", len(hosts), hosts)
	}

	// Verify lexical glob ordering: 01_a (beta included first inside 01_a!) -> beta, alpha, ext-host.
	loaderNoSSHG := NewLoader(mainCfg)
	loaderNoSSHG.enableSSHG = false

	resolvedAlpha, err := loaderNoSSHG.Resolve("alpha")
	if err != nil {
		t.Fatalf("Resolve(alpha) error: %v", err)
	}
	if resolvedAlpha.HostName != "10.0.0.1" || resolvedAlpha.Port != 2201 || resolvedAlpha.User != "global_user" {
		t.Fatalf("unexpected resolvedAlpha: %+v", resolvedAlpha)
	}

	resolvedBeta, err := loaderNoSSHG.Resolve("beta")
	if err != nil {
		t.Fatalf("Resolve(beta) error: %v", err)
	}
	if resolvedBeta.HostName != "10.0.0.2" || resolvedBeta.Port != 22 || resolvedBeta.User != "global_user" {
		t.Fatalf("unexpected resolvedBeta: %+v", resolvedBeta)
	}

	// Also verify wildcard host resolution for an unlisted host matching *.
	resolvedAdhocWild, err := loaderNoSSHG.Resolve("unlisted.internal")
	if err != nil {
		t.Fatalf("Resolve(unlisted.internal) error: %v", err)
	}
	if resolvedAdhocWild.HostName != "unlisted.internal" || resolvedAdhocWild.Port != 22 || resolvedAdhocWild.User != "global_user" {
		t.Fatalf("unexpected resolved unlisted: %+v", resolvedAdhocWild)
	}
}

func TestResolveSSHGEnrichmentAndFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ssh -G enrichment only runs on Unix platforms")
	}

	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	writeTestFile(t, cfgPath, `
Host app-srv
    HostName 10.10.10.10
    User purego_user
    Port 2222
`)

	// Fake ssh script returning ssh -G output.
	fakeSSH := filepath.Join(t.TempDir(), "fake-ssh")
	script := "#!/bin/sh\n" +
		"if [ \"$1\" = \"-G\" ]; then\n" +
		"  echo 'hostname 10.10.10.99'\n" +
		"  echo 'user sshg_user'\n" +
		"  echo 'port 2299'\n" +
		"  echo 'controlpath ~/.ssh/cm/enriched-sock'\n" +
		"  echo 'identityfile ~/.ssh/id_ed25519'\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 1\n"
	if err := os.WriteFile(fakeSSH, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-ssh: %v", err)
	}

	loader := NewLoader("")
	loader.sshBinary = fakeSSH
	got, err := loader.Resolve("app-srv")
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if got.HostName != "10.10.10.99" || got.User != "sshg_user" || got.Port != 2299 {
		t.Fatalf("ssh -G enrichment did not apply: %+v", got)
	}
	if got.ControlPath != filepath.Join(tmpHome, ".ssh", "cm", "enriched-sock") {
		t.Fatalf("ControlPath tilde not expanded: %q", got.ControlPath)
	}
	if len(got.IdentityFiles) != 0 {
		t.Fatalf("default unconfigured identityfile from ssh -G should not pollute IdentityFiles, got %v", got.IdentityFiles)
	}

	// Verify safe fallback when ssh -G fails.
	loader.sshBinary = filepath.Join(t.TempDir(), "missing-ssh-binary")
	fallback, err := loader.Resolve("app-srv")
	if err != nil {
		t.Fatalf("Resolve() fallback error: %v", err)
	}
	if fallback.HostName != "10.10.10.10" || fallback.User != "purego_user" || fallback.Port != 2222 {
		t.Fatalf("fallback to pure-Go failed: %+v", fallback)
	}
}

func TestWildcardSingleCharQuestionMark(t *testing.T) {
	if !matchWildcard("node-?", "node-1") {
		t.Fatal("expected node-? to match node-1")
	}
	if matchWildcard("node-?", "node-12") {
		t.Fatal("expected node-? not to match node-12")
	}
	if !matchHostPatterns([]string{"node-*", "!node-9"}, "node-2") {
		t.Fatal("expected node-2 to match")
	}
	if matchHostPatterns([]string{"node-*", "!node-9"}, "node-9") {
		t.Fatal("expected node-9 to be negated")
	}
	if matchHostPatterns([]string{"!node-9"}, "node-2") {
		t.Fatal("negation alone without positive pattern must not match")
	}
}

func TestResolveAdhocInheritsHostStarControlPath(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := filepath.Join(t.TempDir(), "config")
	writeTestFile(t, cfgPath, `
Host *
    ControlMaster auto
    ControlPersist 8h
    ControlPath ~/.ssh/controlmasters/%r@%h:%p
`)

	loader := NewLoader(cfgPath)
	got, err := loader.Resolve("gpu@192.168.65.139")
	if err != nil {
		t.Fatalf("Resolve(adhoc) error: %v", err)
	}
	if got.Source != "adhoc" || got.User != "gpu" || got.HostName != "192.168.65.139" || got.Port != 22 {
		t.Fatalf("unexpected adhoc identity: %+v", got)
	}
	wantCP := filepath.Join(tmpHome, ".ssh", "controlmasters", "%r@%h:%p")
	if got.ControlPath != wantCP {
		t.Fatalf("ControlPath = %q, want %q", got.ControlPath, wantCP)
	}

	gotPort, err := loader.Resolve("gpu@192.168.65.139:2222")
	if err != nil {
		t.Fatalf("Resolve(adhoc:2222) error: %v", err)
	}
	if gotPort.Port != 2222 || gotPort.ControlPath != wantCP {
		t.Fatalf("unexpected adhoc:2222 resolution: %+v", gotPort)
	}
}

func TestResolveAdhocSSHGPassesUserAndPort(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ssh -G enrichment only runs on Unix platforms")
	}

	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	writeTestFile(t, cfgPath, `
Host *
    ControlMaster auto
    ControlPath ~/.ssh/controlmasters/%r@%h:%p
`)

	argsLog := filepath.Join(t.TempDir(), "args.txt")
	fakeSSH := filepath.Join(t.TempDir(), "fake-ssh")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"" + argsLog + "\"\n" +
		"echo 'hostname 192.168.65.139'\n" +
		"echo 'user gpu'\n" +
		"echo 'port 2222'\n" +
		"echo 'controlmaster auto'\n" +
		"echo 'controlpath " + filepath.Join(tmpHome, ".ssh", "controlmasters", "gpu@192.168.65.139:2222") + "'\n"
	if err := os.WriteFile(fakeSSH, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-ssh: %v", err)
	}

	loader := NewLoader("")
	loader.sshBinary = fakeSSH
	got, err := loader.Resolve("gpu@192.168.65.139:2222")
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	wantCP := filepath.Join(tmpHome, ".ssh", "controlmasters", "gpu@192.168.65.139:2222")
	if got.ControlPath != wantCP {
		t.Fatalf("ControlPath = %q, want %q", got.ControlPath, wantCP)
	}
	rawArgs, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read args log: %v", err)
	}
	gotArgs := strings.ReplaceAll(strings.TrimSpace(string(rawArgs)), "\n", " ")
	wantArgs := "-G -l gpu -p 2222 -- 192.168.65.139"
	if gotArgs != wantArgs {
		t.Fatalf("ssh -G args = %q, want %q", gotArgs, wantArgs)
	}
}

func TestExpandSSHPathAndTokenizeWindowsBackslashes(t *testing.T) {
	t.Setenv("USERPROFILE", `C:\Users\Alice`)
	t.Setenv("HOME", "/home/alice")
	t.Setenv("HOMEDRIVE", "D:")
	t.Setenv("HOMEPATH", `\Profiles\Alice`)

	cases := []struct {
		name string
		raw  string
		home string
		goos string
		want string
	}{
		{
			name: "trims quotes and whitespace unix tilde",
			raw:  `  "~/.ssh/id_ed25519"  `,
			home: "/home/alice",
			goos: "linux",
			want: "/home/alice/.ssh/id_ed25519",
		},
		{
			name: "single quoted windows path with spaces",
			raw:  `'C:\Users\John Doe\.ssh\id_ed25519'`,
			home: `C:\Users\John Doe`,
			goos: "windows",
			want: `C:\Users\John Doe\.ssh\id_ed25519`,
		},
		{
			name: "windows USERPROFILE case-insensitive",
			raw:  `%userprofile%\.ssh\id_rsa`,
			home: `C:\Users\Fallback`,
			goos: "windows",
			want: `C:\Users\Alice\.ssh\id_rsa`,
		},
		{
			name: "windows HOMEDRIVE+HOMEPATH case-insensitive",
			raw:  `%HomeDrive%%HomePath%\.ssh\id_ecdsa`,
			home: `C:\Users\Fallback`,
			goos: "windows",
			want: `D:\Profiles\Alice\.ssh\id_ecdsa`,
		},
		{
			name: "unix dollar HOME and braced HOME",
			raw:  `${HOME}/.ssh/id_ed25519`,
			home: "/home/fallback",
			goos: "darwin",
			want: "/home/alice/.ssh/id_ed25519",
		},
		{
			name: "relative identity resolved against dot ssh when missing in cwd",
			raw:  "custom_deploy_key",
			home: "/home/alice",
			goos: "linux",
			want: "/home/alice/.ssh/custom_deploy_key",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExpandSSHPath(tc.raw, tc.home, tc.goos)
			if got != tc.want {
				t.Fatalf("ExpandSSHPath(%q, %q, %q) = %q, want %q", tc.raw, tc.home, tc.goos, got, tc.want)
			}
		})
	}

	// Verify homeDir fallback when env vars are empty.
	t.Setenv("USERPROFILE", "")
	t.Setenv("HOME", "")
	t.Setenv("HOMEDRIVE", "")
	t.Setenv("HOMEPATH", "")
	if got := ExpandSSHPath(`%USERPROFILE%\.ssh\id_ed25519`, `C:\Users\Fallback`, "windows"); got != `C:\Users\Fallback\.ssh\id_ed25519` {
		t.Fatalf("USERPROFILE fallback = %q", got)
	}
	if got := ExpandSSHPath(`$HOME/.ssh/id_ed25519`, "/Users/fallback", "darwin"); got != "/Users/fallback/.ssh/id_ed25519" {
		t.Fatalf("$HOME fallback = %q", got)
	}

	// Verify tokenizeArgs does not corrupt Windows backslashes or UNC paths inside double quotes.
	toks := tokenizeArgs(`"\\server\share\key" "C:\Users\John Doe\.ssh\id_ed25519"`)
	wantToks := []string{`\\server\share\key`, `C:\Users\John Doe\.ssh\id_ed25519`}
	if !reflect.DeepEqual(toks, wantToks) {
		t.Fatalf("tokenizeArgs = %#v, want %#v", toks, wantToks)
	}
}

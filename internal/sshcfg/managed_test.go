package sshcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-continue/internal/core"
)

func TestManagedHostSaveEditDeleteAndInclude(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	writeTestFile(t, cfgPath, `
Host existing-box
    HostName 10.0.0.10
    User ops

Host *
    ControlMaster auto
    ControlPersist 8h
    ControlPath ~/.ssh/controlmasters/%r@%h:%p
`)

	loader := NewLoader(cfgPath)
	loader.enableSSHG = false

	// 1. Save a brand-new host using smart user@host:port in HostName.
	if err := loader.SaveHost(core.HostEntry{
		Alias:    "gpu-1",
		HostName: "gpu@192.168.65.139:2222",
	}); err != nil {
		t.Fatalf("SaveHost(gpu-1) error: %v", err)
	}

	// Verify ~/.ssh/config got sentinel Include at top and preserved user blocks verbatim.
	rootBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rootText := string(rootBytes)
	if !strings.HasPrefix(rootText, managedSentinelBegin+"\nInclude "+managedIncludeRel+"\n"+managedSentinelEnd+"\n") {
		t.Fatalf("expected managed Include prepended at top of config, got:\n%s", rootText)
	}
	if !strings.Contains(rootText, "Host existing-box") || !strings.Contains(rootText, "ControlPath ~/.ssh/controlmasters/%r@%h:%p") {
		t.Fatalf("user config blocks were altered:\n%s", rootText)
	}

	// Verify LoadHosts returns both managed and existing hosts, with Host * ControlPath inherited!
	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	var gotGPU, gotExisting *core.HostEntry
	for i := range hosts {
		switch hosts[i].Alias {
		case "gpu-1":
			gotGPU = &hosts[i]
		case "existing-box":
			gotExisting = &hosts[i]
		}
	}
	if gotGPU == nil || gotGPU.Source != "managed" || gotGPU.HostName != "192.168.65.139" || gotGPU.User != "gpu" || gotGPU.Port != 2222 {
		t.Fatalf("unexpected managed host gpu-1: %+v", gotGPU)
	}
	wantCP := filepath.Join(tmpHome, ".ssh", "controlmasters", "%r@%h:%p")
	if gotGPU.ControlPath != wantCP {
		t.Fatalf("managed host did not inherit Host * ControlPath: got %q, want %q", gotGPU.ControlPath, wantCP)
	}
	if gotExisting == nil || gotExisting.Source != "ssh_config" {
		t.Fatalf("existing user host source corrupted: %+v", gotExisting)
	}

	// 2. Edit existing managed host (idempotent Include, no duplicate lines).
	if err := loader.SaveHost(core.HostEntry{
		Alias:         "gpu-1",
		HostName:      "192.168.65.140",
		User:          "root",
		Port:          2200,
		ProxyJump:     "existing-box",
		IdentityFiles: []string{"~/.ssh/id_ed25519"},
	}); err != nil {
		t.Fatalf("SaveHost update error: %v", err)
	}
	rootBytes2, _ := os.ReadFile(cfgPath)
	if strings.Count(string(rootBytes2), managedSentinelBegin) != 1 {
		t.Fatalf("Include sentinel duplicated:\n%s", string(rootBytes2))
	}
	resolved, err := loader.Resolve("gpu-1")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Source != "managed" || resolved.HostName != "192.168.65.140" || resolved.User != "root" || resolved.Port != 2200 || resolved.ProxyJump != "existing-box" {
		t.Fatalf("updated managed host mismatch: %+v", resolved)
	}

	// 3. Cannot delete user's own ~/.ssh/config host.
	if err := loader.DeleteHost("existing-box"); err == nil {
		t.Fatal("expected DeleteHost to reject non-managed user host")
	}

	// 4. Delete managed host cleanly.
	if err := loader.DeleteHost("gpu-1"); err != nil {
		t.Fatalf("DeleteHost(gpu-1) error: %v", err)
	}
	hostsAfter, err := loader.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(hostsAfter) != 1 || hostsAfter[0].Alias != "existing-box" {
		t.Fatalf("unexpected hosts after delete: %+v", hostsAfter)
	}
}

func TestManagedHostRejectsInjection(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config")
	loader := NewLoader(cfgPath)

	badEntries := []core.HostEntry{
		{Alias: "bad host", HostName: "1.2.3.4"},
		{Alias: "bad*", HostName: "1.2.3.4"},
		{Alias: "-flag", HostName: "1.2.3.4"},
		{Alias: "ok", HostName: "1.2.3.4\nProxyCommand id"},
		{Alias: "ok", HostName: "1.2.3.4", User: "root\nLocalCommand id"},
		{Alias: "ok", HostName: "1.2.3.4", Port: 70000},
		{Alias: "ok", HostName: ""},
	}
	for _, bad := range badEntries {
		if err := loader.SaveHost(bad); err == nil {
			t.Errorf("SaveHost(%+v) succeeded, expected rejection", bad)
		}
	}
}

func TestManagedHostProxyJumpCycleAndCompatibility(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	writeTestFile(t, cfgPath, `
Host ssh-bastion
    HostName 10.0.0.1
    User admin

Host ssh-via-app
    HostName 10.0.0.2
    User ops
    ProxyJump app-a
`)
	loader := NewLoader(cfgPath)
	loader.enableSSHG = false

	// 1. Direct self-reference forms must be rejected.
	for _, badJump := range []string{"app-a", "root@app-a:2222", "ssh-bastion,app-a"} {
		err := loader.SaveHost(core.HostEntry{
			Alias:     "app-a",
			HostName:  "10.0.1.10",
			ProxyJump: badJump,
		})
		if err == nil {
			t.Fatalf("expected self-reference rejection for ProxyJump=%q", badJump)
		}
	}

	// 2. Mixed-config 2-node cycle (ssh-via-app -> app-a, proposed app-a -> ssh-via-app) must be rejected.
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "app-a",
		HostName:  "10.0.1.10",
		ProxyJump: "ssh-via-app",
	}); err == nil {
		t.Fatal("expected cycle rejection for app-a -> ssh-via-app -> app-a")
	}

	// 3. Valid acyclic chain: app-a -> ssh-bastion, app-b -> app-a, app-c -> app-b.
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "app-a",
		HostName:  "10.0.1.10",
		ProxyJump: "ssh-bastion",
	}); err != nil {
		t.Fatalf("SaveHost(app-a) failed: %v", err)
	}
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "app-b",
		HostName:  "10.0.1.20",
		ProxyJump: "app-a",
	}); err != nil {
		t.Fatalf("SaveHost(app-b) failed: %v", err)
	}
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "app-c",
		HostName:  "10.0.1.30",
		ProxyJump: "app-b",
	}); err != nil {
		t.Fatalf("SaveHost(app-c) failed: %v", err)
	}

	// 4. 3-node cycle (editing app-a to proxy through app-c) must be rejected.
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "app-a",
		HostName:  "10.0.1.10",
		ProxyJump: "app-c",
	}); err == nil {
		t.Fatal("expected 3-node cycle rejection for app-a -> app-c -> app-b -> app-a")
	}

	// 5. Legacy multi-hop ProxyJump compatibility and "none" clearing.
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "legacy-multi",
		HostName:  "10.0.2.5",
		ProxyJump: "ssh-bastion,app-a",
	}); err != nil {
		t.Fatalf("SaveHost(legacy-multi) failed: %v", err)
	}
	resolved, err := loader.Resolve("legacy-multi")
	if err != nil || resolved.ProxyJump != "ssh-bastion,app-a" {
		t.Fatalf("expected preserved multi-hop ProxyJump, got %+v err=%v", resolved, err)
	}

	if err := loader.SaveHost(core.HostEntry{
		Alias:     "app-b",
		HostName:  "10.0.1.20",
		ProxyJump: "none",
	}); err != nil {
		t.Fatalf("SaveHost(app-b, none) failed: %v", err)
	}
	resolvedB, err := loader.Resolve("app-b")
	if err != nil || resolvedB.ProxyJump != "" {
		t.Fatalf("expected ProxyJump=none cleared to empty, got %+v err=%v", resolvedB, err)
	}
}

func TestManagedHostRenameUpdatesProxyJumpAndRejectsCollision(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	writeTestFile(t, cfgPath, `
Host existing-user-host
    HostName 10.0.0.1
    User ops
`)
	loader := NewLoader(cfgPath)
	loader.enableSSHG = false

	if err := loader.SaveHost(core.HostEntry{Alias: "jump-old", HostName: "10.0.1.1", User: "root"}); err != nil {
		t.Fatal(err)
	}
	if err := loader.SaveHost(core.HostEntry{Alias: "app-child", HostName: "10.0.1.2", User: "root", ProxyJump: "jump-old"}); err != nil {
		t.Fatal(err)
	}
	if err := loader.SaveHost(core.HostEntry{Alias: "app-multi", HostName: "10.0.1.3", User: "root", ProxyJump: "existing-user-host,admin@jump-old:2222"}); err != nil {
		t.Fatal(err)
	}

	// Colliding with user-authored host or another managed host must fail.
	if err := loader.RenameHost("jump-old", core.HostEntry{Alias: "existing-user-host", HostName: "10.0.1.1"}); err == nil {
		t.Fatal("expected collision error when renaming to existing ssh_config alias")
	}
	if err := loader.RenameHost("jump-old", core.HostEntry{Alias: "app-child", HostName: "10.0.1.1"}); err == nil {
		t.Fatal("expected collision error when renaming to another managed alias")
	}

	// Valid rename updates alias in-place and rewrites downstream managed ProxyJump references.
	if err := loader.RenameHost("jump-old", core.HostEntry{Alias: "jump-new", HostName: "10.0.1.1", User: "root"}); err != nil {
		t.Fatalf("RenameHost failed: %v", err)
	}
	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	var sawOld, sawNew bool
	for _, h := range hosts {
		if h.Alias == "jump-old" {
			sawOld = true
		}
		if h.Alias == "jump-new" {
			sawNew = true
		}
	}
	if sawOld || !sawNew {
		t.Fatalf("expected jump-old replaced by jump-new, hosts=%+v", hosts)
	}
	child, err := loader.Resolve("app-child")
	if err != nil || child.ProxyJump != "jump-new" {
		t.Fatalf("expected app-child ProxyJump rewritten to jump-new, got %+v err=%v", child, err)
	}
	multi, err := loader.Resolve("app-multi")
	if err != nil || multi.ProxyJump != "existing-user-host,admin@jump-new:2222" {
		t.Fatalf("expected app-multi ProxyJump rewritten, got %+v err=%v", multi, err)
	}
}

func TestManagedHostDefaultRootUserAndQuotedWindowsIdentity(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	writeTestFile(t, cfgPath, `
Host unmanaged-box
    HostName 10.0.0.50
`)
	loader := NewLoader(cfgPath)
	loader.enableSSHG = false

	// 1. Saving managed host without User defaults User to "root", and strips outer quotes on IdentityFiles.
	if err := loader.SaveHost(core.HostEntry{
		Alias:         "managed-default-user",
		HostName:      "10.0.0.60",
		IdentityFiles: []string{`"C:\Users\Alice\.ssh\id_ed25519"`, `  "C:\Users\John Doe\.ssh\id_rsa"  `},
	}); err != nil {
		t.Fatalf("SaveHost error: %v", err)
	}

	managedRaw, err := os.ReadFile(loader.ManagedConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	managedText := string(managedRaw)
	if !strings.Contains(managedText, "    User root\n") {
		t.Fatalf("expected persisted User root in managed config:\n%s", managedText)
	}
	if strings.Contains(managedText, `""`) || !strings.Contains(managedText, `IdentityFile C:\Users\Alice\.ssh\id_ed25519`) {
		t.Fatalf("expected un-double-quoted Windows key path:\n%s", managedText)
	}
	if !strings.Contains(managedText, `IdentityFile "C:\Users\John Doe\.ssh\id_rsa"`) {
		t.Fatalf("expected single pair of quotes for path with spaces:\n%s", managedText)
	}

	// 2. Pre-upgrade managed block without User line resolves to User="root",
	// while unmanaged host preserves empty User (standard OpenSSH behavior).
	writeTestFile(t, loader.ManagedConfigPath(), `
Host pre-upgrade-managed
    HostName 10.0.0.61
`)
	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	byAlias := make(map[string]core.HostEntry, len(hosts))
	for _, h := range hosts {
		byAlias[h.Alias] = h
	}
	if byAlias["pre-upgrade-managed"].Source != "managed" || byAlias["pre-upgrade-managed"].User != "root" {
		t.Fatalf("pre-upgrade managed host in LoadHosts should default User=root, got %+v", byAlias["pre-upgrade-managed"])
	}
	if byAlias["unmanaged-box"].Source != "ssh_config" || byAlias["unmanaged-box"].User != "" {
		t.Fatalf("unmanaged host must NOT force User=root, got %+v", byAlias["unmanaged-box"])
	}

	resolvedManaged, err := loader.Resolve("pre-upgrade-managed")
	if err != nil || resolvedManaged.User != "root" {
		t.Fatalf("Resolve(pre-upgrade-managed) = %+v, err=%v", resolvedManaged, err)
	}
	resolvedUnmanaged, err := loader.Resolve("unmanaged-box")
	if err != nil || resolvedUnmanaged.User != "" {
		t.Fatalf("Resolve(unmanaged-box) should preserve empty User, got %+v err=%v", resolvedUnmanaged, err)
	}
}

func TestManagedHostImportHostsBatchJumpAndNeverOverwrite(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := DefaultConfigPath()
	origRoot := `Host root-existing
    HostName 10.0.0.10
    User ops

Host *
    ControlMaster auto
    ControlPath ~/.ssh/cm/%r@%h:%p
`
	writeTestFile(t, cfgPath, origRoot)

	loader := NewLoader(cfgPath)
	loader.enableSSHG = false

	// 1. All-skipped batch when managed file does not exist yet must NOT touch ~/.ssh/config or create managed file.
	repSkipOnly, err := loader.ImportHosts([]core.HostEntry{
		{Alias: "root-existing", HostName: "192.168.99.99", User: "hacker"},
	})
	if err != nil {
		t.Fatalf("ImportHosts(skip-only) error: %v", err)
	}
	if len(repSkipOnly.Imported) != 0 || len(repSkipOnly.Skipped) != 1 || repSkipOnly.Skipped[0] != "root-existing" {
		t.Fatalf("unexpected skip-only report: %+v", repSkipOnly)
	}
	if _, statErr := os.Stat(loader.ManagedConfigPath()); !os.IsNotExist(statErr) {
		t.Fatalf("expected managed config NOT created when 0 hosts imported, statErr=%v", statErr)
	}
	rawRootAfterSkip, _ := os.ReadFile(cfgPath)
	if string(rawRootAfterSkip) != origRoot {
		t.Fatalf("root config modified on 0-import batch:\n%s", string(rawRootAfterSkip))
	}

	// Pre-populate one managed host to verify it is also never overwritten.
	if err := loader.SaveHost(core.HostEntry{
		Alias:    "managed-existing",
		HostName: "10.0.0.20",
		User:     "ubuntu",
		Port:     2202,
	}); err != nil {
		t.Fatalf("SaveHost(managed-existing) error: %v", err)
	}

	// 2. Batch import where app references jump host imported later in the SAME batch,
	// plus collisions against root config, existing managed config, and intra-batch duplicate alias.
	batch := []core.HostEntry{
		{Alias: "batch-app", HostName: "10.10.2.5", User: "deploy", Port: 2222, ProxyJump: "batch-bastion"},
		{Alias: "batch-bastion", HostName: "203.0.113.10", User: "admin", IdentityFiles: []string{"~/.ssh/id_ed25519"}},
		{Alias: "root-existing", HostName: "192.168.88.88", User: "override"},
		{Alias: "managed-existing", HostName: "192.168.77.77", User: "override"},
		{Alias: "batch-app", HostName: "10.10.9.9", User: "dup-in-batch"},
	}
	rep, err := loader.ImportHosts(batch)
	if err != nil {
		t.Fatalf("ImportHosts(batch) error: %v", err)
	}
	if strings.Join(rep.Imported, ",") != "batch-app,batch-bastion" {
		t.Fatalf("Imported = %v, want [batch-app batch-bastion]", rep.Imported)
	}
	if strings.Join(rep.Skipped, ",") != "root-existing,managed-existing,batch-app" {
		t.Fatalf("Skipped = %v, want [root-existing managed-existing batch-app]", rep.Skipped)
	}

	// Verify existing hosts were NEVER overwritten and new hosts were persisted cleanly.
	hosts, err := loader.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	byAlias := make(map[string]core.HostEntry, len(hosts))
	for _, h := range hosts {
		byAlias[h.Alias] = h
	}
	if byAlias["root-existing"].HostName != "10.0.0.10" || byAlias["root-existing"].User != "ops" {
		t.Fatalf("root-existing was overwritten: %+v", byAlias["root-existing"])
	}
	if byAlias["managed-existing"].HostName != "10.0.0.20" || byAlias["managed-existing"].Port != 2202 {
		t.Fatalf("managed-existing was overwritten: %+v", byAlias["managed-existing"])
	}
	if byAlias["batch-app"].HostName != "10.10.2.5" || byAlias["batch-app"].ProxyJump != "batch-bastion" || byAlias["batch-app"].Port != 2222 {
		t.Fatalf("batch-app mismatch: %+v", byAlias["batch-app"])
	}
	if byAlias["batch-bastion"].HostName != "203.0.113.10" || byAlias["batch-bastion"].User != "admin" {
		t.Fatalf("batch-bastion mismatch: %+v", byAlias["batch-bastion"])
	}

	// 3. Intra-batch ProxyJump cycle (cycle-a -> cycle-b -> cycle-a) and self-loop must fail atomically without writing.
	beforeCycleBytes, _ := os.ReadFile(loader.ManagedConfigPath())
	if _, err := loader.ImportHosts([]core.HostEntry{
		{Alias: "cycle-a", HostName: "10.0.9.1", ProxyJump: "cycle-b"},
		{Alias: "cycle-b", HostName: "10.0.9.2", ProxyJump: "cycle-a"},
	}); err == nil {
		t.Fatal("expected ImportHosts to reject intra-batch ProxyJump cycle")
	}
	if _, err := loader.ImportHosts([]core.HostEntry{
		{Alias: "self-loop", HostName: "10.0.9.3", ProxyJump: "root@self-loop:22"},
	}); err == nil {
		t.Fatal("expected ImportHosts to reject ProxyJump self-loop")
	}
	afterCycleBytes, _ := os.ReadFile(loader.ManagedConfigPath())
	if string(beforeCycleBytes) != string(afterCycleBytes) {
		t.Fatal("managed config was mutated after failed cycle ImportHosts")
	}
}

package importer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"ssh-continue/internal/core"
	"ssh-continue/internal/sshcfg"
)

var forbiddenImporterOSPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bmac\s*os\b`),
	regexp.MustCompile(`(?i)\bos\s*x\b`),
	regexp.MustCompile(`(?i)\bmacos\b`),
	regexp.MustCompile(`(?i)\bmac\b`),
	regexp.MustCompile(`(?i)\bdarwin\b`),
	regexp.MustCompile(`(?i)\bwindows\b`),
	regexp.MustCompile(`(?i)\bwin(10|11|32|64)?\b`),
	regexp.MustCompile(`(?i)\blinux\b`),
	regexp.MustCompile(`(?i)\bubuntu\b`),
	regexp.MustCompile(`(?i)\bdebian\b`),
	regexp.MustCompile(`操作系统|切换系统|选择系统|系统选择|系统平台`),
}

func assertNoOSNames(t *testing.T, label, text string) {
	t.Helper()
	for _, re := range forbiddenImporterOSPatterns {
		if m := re.FindString(text); m != "" {
			t.Fatalf("%s contains forbidden OS name %q in %q", label, m, text)
		}
	}
}

func encodeUTF16WithBOM(s string, order binary.ByteOrder) []byte {
	u16 := utf16.Encode([]rune(s))
	var buf bytes.Buffer
	if order == binary.LittleEndian {
		buf.Write([]byte{0xFF, 0xFE})
	} else {
		buf.Write([]byte{0xFE, 0xFF})
	}
	var tmp [2]byte
	for _, code := range u16 {
		order.PutUint16(tmp[:], code)
		buf.Write(tmp[:])
	}
	return buf.Bytes()
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSanitizeAliasPassesManagedValidation(t *testing.T) {
	cases := []struct {
		raw      string
		fallback string
		want     string
	}{
		{"Prod / Web (01)", "10.0.0.1", "Prod-Web-01"},
		{"---*bad?!alias---", "10.0.0.2", "bad-alias"},
		{"生产环境 (主库/01)", "10.0.0.3", "生产环境-主库-01"},
		{"   ***   ", "2001:db8::1", "2001-db8-1"},
		{"", "", "host"},
		{"-leading-flag", "1.2.3.4", "leading-flag"},
		{`quote"hash#space tab`, "1.2.3.4", "quote-hash-space-tab"},
	}

	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	loader := sshcfg.NewLoader(filepath.Join(tmpHome, ".ssh", "config"))

	var entries []core.HostEntry
	for i, tc := range cases {
		got := SanitizeAlias(tc.raw, tc.fallback)
		if got != tc.want {
			t.Fatalf("SanitizeAlias(%q, %q) = %q, want %q", tc.raw, tc.fallback, got, tc.want)
		}
		entries = append(entries, core.HostEntry{
			Alias:    got,
			HostName: "10.0.0.1",
			Port:     2200 + i,
		})
	}
	rep, err := loader.ImportHosts(entries)
	if err != nil {
		t.Fatalf("ImportHosts rejected SanitizeAlias outputs: %v", err)
	}
	if len(rep.Imported) != len(cases) {
		t.Fatalf("expected all %d sanitized aliases imported, got %+v", len(cases), rep)
	}
}

func TestAnnotateConflictsAndDeduplication(t *testing.T) {
	existing := []core.HostEntry{
		{Alias: "prod-web", HostName: "10.0.0.1", User: "root", Port: 22},
		{Alias: "web-2", HostName: "10.0.0.99", User: "root", Port: 22},
		{Alias: "db-primary", HostName: "db.internal", User: "postgres", Port: 2222},
	}

	raw := []Candidate{
		{
			Source:     SourceXshell,
			SourceName: "Xshell",
			OriginName: "prod-web",
			Entry:      core.HostEntry{Alias: "prod-web", HostName: "10.0.9.9", User: "root", Port: 22},
		},
		{
			Source:     SourceMobaXterm,
			SourceName: "MobaXterm",
			OriginName: "DB Copy",
			Entry:      core.HostEntry{Alias: "DB-Copy", HostName: "DB.INTERNAL", User: "postgres", Port: 2222},
		},
		{
			Source:     SourceXshell,
			SourceName: "Xshell",
			OriginName: "web",
			OriginPath: "/a/web.xsh",
			Entry:      core.HostEntry{Alias: "web", HostName: "10.0.1.1", User: "ops", Port: 22},
		},
		{
			Source:     SourceTabby,
			SourceName: "Tabby",
			OriginName: "web",
			OriginPath: "/b/config.yaml",
			Entry:      core.HostEntry{Alias: "web", HostName: "10.0.1.2", User: "ops", Port: 22},
		},
		{
			Source:     SourceTabby,
			SourceName: "Tabby",
			OriginName: "app-behind-web",
			OriginPath: "/b/config.yaml",
			Entry:      core.HostEntry{Alias: "app-behind-web", HostName: "10.0.1.3", User: "ops", Port: 22, ProxyJump: "web"},
		},
	}

	got := AnnotateConflicts(raw, existing)
	if len(got) != 5 {
		t.Fatalf("len(got) = %d, want 5", len(got))
	}

	// 0: Alias conflict -> Conflict=true, "名称已存在"
	if !got[0].Conflict || got[0].Duplicate || got[0].ConflictNote != "名称已存在" {
		t.Fatalf("got[0] conflict mismatch: %+v", got[0])
	}
	assertNoOSNames(t, "ConflictNote[0]", got[0].ConflictNote)

	// 1: Endpoint duplicate (case-insensitive host + same user & port) -> Duplicate=true, "主机已存在"
	if got[1].Conflict || !got[1].Duplicate || got[1].ConflictNote != "主机已存在" {
		t.Fatalf("got[1] duplicate mismatch: %+v", got[1])
	}
	assertNoOSNames(t, "ConflictNote[1]", got[1].ConflictNote)

	// 2 & 3: Non-conflicting duplicate alias "web"; since "web-2" is already in existing, second must pick "web-3"!
	if got[2].Entry.Alias != "web" || got[2].Conflict || got[2].Duplicate {
		t.Fatalf("got[2] expected alias=web clean, got %+v", got[2])
	}
	if got[3].Entry.Alias != "web-3" || got[3].Conflict || got[3].Duplicate {
		t.Fatalf("got[3] expected alias=web-3 (skipping existing web-2), got %+v", got[3])
	}

	// 4: Tabby peer referencing "web" within same Tabby file must have ProxyJump updated to "web-3"!
	if got[4].Entry.ProxyJump != "web-3" {
		t.Fatalf("got[4] expected ProxyJump rewritten to web-3, got %q", got[4].Entry.ProxyJump)
	}
}

func TestScanLocalIsolationIronRule(t *testing.T) {
	// Poison process environment with a fake host directory containing discoverable sessions.
	poisonHome := t.TempDir()
	writeFixture(t, filepath.Join(poisonHome, "Documents", "MobaXterm", "MobaXterm.ini"), []byte(`
[Bookmarks]
SubRep=
ImgNum=42
poison-host=#109#0%198.51.100.99%22%root
`))
	writeFixture(t, filepath.Join(poisonHome, ".config", "tabby", "config.yaml"), []byte(`
profiles:
  - type: ssh
    name: poison-tabby
    options:
      host: 198.51.100.98
      user: root
`))
	t.Setenv("HOME", poisonHome)
	t.Setenv("USERPROFILE", poisonHome)
	t.Setenv("APPDATA", filepath.Join(poisonHome, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(poisonHome, "AppData", "Local"))

	// Isolated empty HomeDir with ReadPuTTYFn == nil MUST NEVER read poisonHome or OS registry.
	isolatedHome := t.TempDir()
	res := ScanLocal(ScanEnv{HomeDir: isolatedHome, OS: "windows"}, nil)
	if len(res.Candidates) != 0 || len(res.Sources) != 0 {
		t.Fatalf("expected strict isolation (0 candidates), got: %+v", res)
	}
}

func TestScanLocalAllSevenToolsAndEndToEndImport(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	const leakedPassword = "SUPER_SECRET_PASSWORD_DO_NOT_READ_9911"

	// 1. Xshell: UTF-16LE BOM (non-path UserKey), UTF-16BE BOM (valid key path), UTF-8 (.ppk key), plus TELNET skipped.
	xshellDir := filepath.Join(tmpHome, "Documents", "NetSarang Computer", "7", "Xshell", "Sessions")
	xshellUTF16LE := "[SessionInfo]\r\nVersion=7.0\r\n[CONNECTION]\r\nProtocol=SSH\r\nHost=10.1.0.1\r\nPort=2201\r\n" +
		"[CONNECTION:AUTHENTICATION]\r\nUserName=ops\r\nUserKey=internal_key_slot\r\nPassword=" + leakedPassword + "\r\n"
	writeFixture(t, filepath.Join(xshellDir, "生产 Web (01).xsh"), encodeUTF16WithBOM(xshellUTF16LE, binary.LittleEndian))

	xshellUTF16BE := "[CONNECTION]\nProtocol=SSH\nHost=10.1.0.2\nPort=22\n[CONNECTION:AUTHENTICATION]\nUserName=deploy\nUserKey=~/.ssh/xshell_ed25519\n"
	writeFixture(t, filepath.Join(xshellDir, "xshell-be.xsh"), encodeUTF16WithBOM(xshellUTF16BE, binary.BigEndian))

	xshellPPK := "[CONNECTION]\nProtocol=SSH\nHost=10.1.0.3\n[CONNECTION:AUTHENTICATION]\nUserName=admin\nUserKey=C:\\keys\\legacy.ppk\n"
	writeFixture(t, filepath.Join(xshellDir, "xshell-ppk.xsh"), []byte(xshellPPK))

	xshellTelnet := "[CONNECTION]\nProtocol=TELNET\nHost=10.1.0.4\nPort=23\n"
	writeFixture(t, filepath.Join(xshellDir, "legacy-telnet.xsh"), []byte(xshellTelnet))

	// 2. MobaXterm: SSH in [Bookmarks] & [Bookmarks_1]; ignore RDP/VNC/Telnet/SFTP.
	mobaPath := filepath.Join(tmpHome, "AppData", "Roaming", "MobaXterm", "MobaXterm.ini")
	writeFixture(t, mobaPath, []byte(`
[Misc]
Passwords=`+leakedPassword+`

[Bookmarks]
SubRep=
ImgNum=42
Moba Prod=#109#0%10.2.0.1%2222%mobauser%%-1%-1%%%%%0%0%0%_ProfileDir_\.ssh\moba_rsa%%-1%0%0%0%%1080%%0%0%1#MobaFont%10
Skipped RDP=#91#4%10.2.0.2%3389%Administrator%
Skipped VNC=#128#5%10.2.0.3%5900%%
Skipped Telnet=#98#1%10.2.0.4%23%root%
Skipped SFTP=#140#7%10.2.0.5%22%root%

[Bookmarks_1]
SubRep=Cloud
ImgNum=41
Moba Cloud=#109#0%10.2.0.6%%cloud
`))

	// 3. PuTTY via injected ReadPuTTYFn: URL-decode, Default Settings skip, non-SSH skip, user@host, .ppk skip.
	puttySessions := []PuTTYSession{
		{Name: "Default%20Settings", HostName: "10.3.0.99", Protocol: "ssh", Port: 22},
		{Name: "Default Settings", HostName: "10.3.0.98", Protocol: "ssh", Port: 22},
		{Name: "COM1%20Serial", HostName: "COM1", Protocol: "serial", Port: 9600},
		{Name: "PuTTY%20Bastion%20%2801%29", HostName: "ec2-user@10.3.0.1", UserName: "", Protocol: "ssh", Port: 22, PublicKeyFile: `C:\keys\putty.ppk`},
		{Name: "C++Build%20Node", HostName: "10.3.0.2", UserName: "builder", Protocol: "ssh", Port: 2220},
	}

	// 4. FinalShell: conn/*.json (skip folder & RDP, never read password).
	fsDir := filepath.Join(tmpHome, "AppData", "Local", "finalshell", "conn")
	writeFixture(t, filepath.Join(fsDir, "folder_1.json"), []byte(`{"name":"生产分组","is_folder":true}`))
	writeFixture(t, filepath.Join(fsDir, "rdp_1.json"), []byte(`{"name":"桌面机","host":"10.4.0.9","port":3389,"user_name":"admin","type":101,"password":"`+leakedPassword+`"}`))
	writeFixture(t, filepath.Join(fsDir, "rdp_2.json"), []byte(`{"name":"桌面机2","host":"10.4.0.10","port":3389,"protocol":"RDP"}`))
	writeFixture(t, filepath.Join(fsDir, "ssh_1.json"), []byte(`{"name":"FinalShell 节点","host":"10.4.0.1","port":"2204","user_name":"fsuser","type":100,"password":"`+leakedPassword+`"}`))

	// 5. Tabby: config.yaml with jumpHost by profile ID and name, file:// privateKeys, multi-line CSS, non-SSH skip.
	tabbyPath := filepath.Join(tmpHome, "AppData", "Roaming", "tabby", "config.yaml")
	writeFixture(t, tabbyPath, []byte(`
version: 7
vault:
  secret: `+leakedPassword+`
terminal:
  customCSS: |
    .terminal {
      font-size: 13px;
    }
profiles:
  - type: local
    name: Local Shell
    options: {}
  - id: ssh:custom:Tabby-Jump:1001
    type: ssh
    name: "Tabby Jump"
    options:
      host: 10.5.0.1
      port: 22
      user: jumpuser
      password: "`+leakedPassword+`"
      privateKeys:
        - file:///Users/alice/.ssh/tabby_ed25519
  - id: ssh:custom:Tabby-App:1002
    type: ssh
    name: 'Tabby App (Internal)'
    options:
      host: 10.5.0.2
      port: 2205
      user: appuser
      jumpHost: ssh:custom:Tabby-Jump:1001
      privateKeys: ['C:\keys\tabby.ppk']
`))

	// 6. WindTerm: profiles/*/terminal/user.sessions JSON (SSH imported, Serial/Local skipped).
	windPath := filepath.Join(tmpHome, ".wind", "profiles", "default.v10", "terminal", "user.sessions")
	writeFixture(t, windPath, []byte(`{
  "sessions": [
    {
      "session.label": "WindTerm Core",
      "session.protocol": "SSH",
      "session.target": "10.6.0.1",
      "session.port": 2206,
      "session.user": "winduser",
      "session.privateKey": "~/.ssh/wind_key",
      "session.password": "`+leakedPassword+`"
    },
    {
      "session.label": "Serial Port",
      "session.protocol": "Serial",
      "session.target": "COM3"
    }
  ]
}`))

	// 7. SecureCRT: Sessions/**/*.ini (skip __FolderData__.ini / Default.ini, hex DWORD port 00000016->22 & 000008ae->2222).
	crtDir := filepath.Join(tmpHome, "AppData", "Roaming", "VanDyke", "Config", "Sessions")
	writeFixture(t, filepath.Join(crtDir, "__FolderData__.ini"), []byte(`S:"Protocol Name"=SSH2`+"\n"+`S:"Hostname"=10.7.0.99`+"\n"))
	writeFixture(t, filepath.Join(crtDir, "Default.ini"), []byte(`S:"Protocol Name"=SSH2`+"\n"+`S:"Hostname"=10.7.0.98`+"\n"))
	writeFixture(t, filepath.Join(crtDir, "TelnetOld.ini"), []byte(`S:"Protocol Name"=Telnet`+"\n"+`S:"Hostname"=10.7.0.97`+"\n"))
	writeFixture(t, filepath.Join(crtDir, "Prod", "CRT-SSH2.ini"), []byte(
		`S:"Protocol Name"=SSH2`+"\r\n"+
			`S:"Hostname"=10.7.0.1`+"\r\n"+
			`D:"[SSH2] Port"=00000016`+"\r\n"+
			`S:"Username"=crtuser`+"\r\n"+
			`S:"Password V2"=02:`+leakedPassword+"\r\n"+
			`S:"Identity Filename V2"=~/.ssh/crt_ed25519`+"\r\n",
	))
	writeFixture(t, filepath.Join(crtDir, "Prod", "CRT-Hex2222.ini"), encodeUTF16WithBOM(
		`S:"Protocol Name"=SSH1`+"\n"+
			`S:"Hostname"=10.7.0.2`+"\n"+
			`D:"[SSH1] Port"=000008ae`+"\n"+
			`S:"Username"=legacy`+"\n",
		binary.LittleEndian,
	))

	res := ScanLocal(ScanEnv{
		HomeDir: tmpHome,
		OS:      "windows",
		ReadPuTTYFn: func() ([]PuTTYSession, error) {
			return puttySessions, nil
		},
	}, nil)

	// Ensure zero password leakage anywhere in serialized ScanResult!
	encodedJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encodedJSON), leakedPassword) {
		t.Fatalf("CRITICAL SECURITY VIOLATION: third-party password leaked into ScanResult JSON!")
	}

	// Verify all 7 sources were discovered in order.
	wantCounts := map[SourceID]int{
		SourceXshell:     3,
		SourceMobaXterm:  2,
		SourcePuTTY:      2,
		SourceFinalShell: 1,
		SourceTabby:      2,
		SourceWindTerm:   1,
		SourceSecureCRT:  2,
	}
	if len(res.Sources) != len(wantCounts) {
		t.Fatalf("len(res.Sources) = %d, want %d; sources=%+v", len(res.Sources), len(wantCounts), res.Sources)
	}
	for _, s := range res.Sources {
		assertNoOSNames(t, "SourceSummary.Name", s.Name)
		if s.ID == SourcePuTTY {
			assertNoOSNames(t, "PuTTY SourceSummary.Origin", s.Origin)
		}
		if s.Count != wantCounts[s.ID] {
			t.Fatalf("source %s count = %d, want %d", s.ID, s.Count, wantCounts[s.ID])
		}
	}

	byAlias := make(map[string]Candidate, len(res.Candidates))
	for _, c := range res.Candidates {
		assertNoOSNames(t, "Candidate.SourceName", c.SourceName)
		assertNoOSNames(t, "Candidate.Warning", c.Warning)
		assertNoOSNames(t, "Candidate.ConflictNote", c.ConflictNote)
		byAlias[c.Entry.Alias] = c
	}
	for _, w := range res.Warnings {
		assertNoOSNames(t, "ScanResult.Warning", w)
	}

	// Spot-check critical format requirements:
	if c, ok := byAlias["生产-Web-01"]; !ok || c.Entry.HostName != "10.1.0.1" || c.Entry.Port != 2201 || c.Entry.User != "ops" || !c.SkippedKey || c.Warning == "" {
		t.Fatalf("Xshell UTF-16LE non-path key mismatch: %+v", c)
	}
	if c, ok := byAlias["xshell-be"]; !ok || len(c.Entry.IdentityFiles) != 1 || c.Entry.IdentityFiles[0] != "~/.ssh/xshell_ed25519" || c.SkippedKey {
		t.Fatalf("Xshell UTF-16BE mismatch: %+v", c)
	}
	if c, ok := byAlias["xshell-ppk"]; !ok || !c.SkippedKey || c.Warning != "已跳过 .ppk 私钥" || len(c.Entry.IdentityFiles) != 0 {
		t.Fatalf("Xshell .ppk mismatch: %+v", c)
	}
	if c, ok := byAlias["Moba-Prod"]; !ok || c.Entry.HostName != "10.2.0.1" || c.Entry.Port != 2222 || c.Entry.User != "mobauser" || len(c.Entry.IdentityFiles) != 1 || c.Entry.IdentityFiles[0] != "~/.ssh/moba_rsa" {
		t.Fatalf("MobaXterm mismatch: %+v", c)
	}
	if c, ok := byAlias["PuTTY-Bastion-01"]; !ok || c.Entry.HostName != "10.3.0.1" || c.Entry.User != "ec2-user" || !c.SkippedKey || c.Warning != "已跳过 .ppk 私钥" {
		t.Fatalf("PuTTY user@host & .ppk mismatch: %+v", c)
	}
	if c, ok := byAlias["C-Build-Node"]; !ok || c.OriginName != "C++Build Node" || c.Entry.Port != 2220 {
		t.Fatalf("PuTTY URL-decode '+' preservation mismatch: %+v", c)
	}
	if c, ok := byAlias["FinalShell-节点"]; !ok || c.Entry.HostName != "10.4.0.1" || c.Entry.Port != 2204 || c.Entry.User != "fsuser" {
		t.Fatalf("FinalShell mismatch: %+v", c)
	}
	if c, ok := byAlias["Tabby-Jump"]; !ok || len(c.Entry.IdentityFiles) != 1 || c.Entry.IdentityFiles[0] != "/Users/alice/.ssh/tabby_ed25519" {
		t.Fatalf("Tabby Jump mismatch: %+v", c)
	}
	if c, ok := byAlias["Tabby-App-Internal"]; !ok || c.Entry.ProxyJump != "Tabby-Jump" || !c.SkippedKey || c.Warning != "已跳过 .ppk 私钥" {
		t.Fatalf("Tabby jumpHost mapping mismatch: %+v", c)
	}
	if c, ok := byAlias["WindTerm-Core"]; !ok || c.Entry.HostName != "10.6.0.1" || c.Entry.Port != 2206 || c.Entry.User != "winduser" {
		t.Fatalf("WindTerm mismatch: %+v", c)
	}
	if c, ok := byAlias["CRT-SSH2"]; !ok || c.Entry.HostName != "10.7.0.1" || c.Entry.Port != 22 || c.Entry.User != "crtuser" {
		t.Fatalf("SecureCRT 00000016->22 mismatch: %+v", c)
	}
	if c, ok := byAlias["CRT-Hex2222"]; !ok || c.Entry.HostName != "10.7.0.2" || c.Entry.Port != 2222 || c.Entry.User != "legacy" {
		t.Fatalf("SecureCRT 000008ae->2222 mismatch: %+v", c)
	}

	// End-to-end: Import all discovered candidates via sshcfg.Loader.ImportHosts!
	cfgPath := filepath.Join(tmpHome, ".ssh", "config")
	loader := sshcfg.NewLoader(cfgPath)
	var toImport []core.HostEntry
	for _, c := range res.Candidates {
		toImport = append(toImport, c.Entry)
	}
	rep, err := loader.ImportHosts(toImport)
	if err != nil {
		t.Fatalf("ImportHosts end-to-end error: %v", err)
	}
	if len(rep.Imported) != len(res.Candidates) || len(rep.Skipped) != 0 {
		t.Fatalf("unexpected ImportReport: %+v", rep)
	}

	loaded, err := loader.LoadHosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != len(res.Candidates) {
		t.Fatalf("LoadHosts returned %d hosts, want %d", len(loaded), len(res.Candidates))
	}

	// Re-scanning against loaded hosts must mark every single candidate as Conflict=true!
	resAfter := ScanLocal(ScanEnv{
		HomeDir: tmpHome,
		OS:      "windows",
		ReadPuTTYFn: func() ([]PuTTYSession, error) {
			return puttySessions, nil
		},
	}, loaded)
	for _, c := range resAfter.Candidates {
		if !c.Conflict || c.ConflictNote != "名称已存在" {
			t.Fatalf("expected re-scanned candidate %s to be marked Conflict=true, got %+v", c.Entry.Alias, c)
		}
	}
}

func TestParseFileSniffingOpenSSHFallbackAnd16MBLimit(t *testing.T) {
	dir := t.TempDir()

	// 1. OpenSSH / Termius exported config (no file extension) with Host * defaults & %h expansion.
	opensshFile := filepath.Join(dir, "termius_ssh_config")
	writeFixture(t, opensshFile, []byte(`
# Exported from Termius
Host *
    User termius
    IdentityFile ~/.ssh/termius_id

Host bastion-eu
    HostName 198.51.100.1
    Port 2222

Host api-1.internal
    HostName %h
    ProxyJump bastion-eu

Match exec "true"
    HostName 192.0.2.99
`))
	sshRes, err := ParseFile(opensshFile, nil)
	if err != nil {
		t.Fatalf("ParseFile(OpenSSH) error: %v", err)
	}
	if len(sshRes.Sources) != 1 || sshRes.Sources[0].ID != SourceOpenSSH || len(sshRes.Candidates) != 2 {
		t.Fatalf("unexpected OpenSSH ParseFile result: %+v", sshRes)
	}
	if sshRes.Candidates[0].Entry.Alias != "bastion-eu" || sshRes.Candidates[0].Entry.User != "termius" || sshRes.Candidates[0].Entry.Port != 2222 {
		t.Fatalf("OpenSSH candidate[0] mismatch: %+v", sshRes.Candidates[0])
	}
	if sshRes.Candidates[1].Entry.Alias != "api-1.internal" || sshRes.Candidates[1].Entry.HostName != "api-1.internal" || sshRes.Candidates[1].Entry.ProxyJump != "bastion-eu" {
		t.Fatalf("OpenSSH candidate[1] mismatch: %+v", sshRes.Candidates[1])
	}

	// 2. Sniffing individual files for Xshell (.xsh), MobaXterm (.ini), SecureCRT (.ini), FinalShell (.json), WindTerm (.sessions), Tabby (.yml).
	xshPath := filepath.Join(dir, "single.xsh")
	writeFixture(t, xshPath, encodeUTF16WithBOM("[CONNECTION]\nProtocol=SSH\nHost=10.9.0.1\n[CONNECTION:AUTHENTICATION]\nUserName=root\n", binary.LittleEndian))
	if r, err := ParseFile(xshPath, nil); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Source != SourceXshell {
		t.Fatalf("ParseFile(.xsh) = %+v, err=%v", r, err)
	}

	mobaPath := filepath.Join(dir, "backup_mobaxterm.ini")
	writeFixture(t, mobaPath, []byte("[Bookmarks]\ndev=#109#0%10.9.0.2%22%dev\n"))
	if r, err := ParseFile(mobaPath, nil); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Source != SourceMobaXterm {
		t.Fatalf("ParseFile(MobaXterm) = %+v, err=%v", r, err)
	}

	crtPath := filepath.Join(dir, "crt_node.ini")
	writeFixture(t, crtPath, []byte("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=10.9.0.3\nD:\"[SSH2] Port\"=00000016\n"))
	if r, err := ParseFile(crtPath, nil); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Source != SourceSecureCRT {
		t.Fatalf("ParseFile(SecureCRT) = %+v, err=%v", r, err)
	}

	fsPath := filepath.Join(dir, "conn.json")
	writeFixture(t, fsPath, []byte(`{"name":"fs","host":"10.9.0.4","port":22,"user_name":"root"}`))
	if r, err := ParseFile(fsPath, nil); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Source != SourceFinalShell {
		t.Fatalf("ParseFile(FinalShell) = %+v, err=%v", r, err)
	}

	wtPath := filepath.Join(dir, "custom.sessions")
	writeFixture(t, wtPath, []byte(`[{"session":{"protocol":"SSH","label":"wt","target":"10.9.0.5","port":22,"user":"root"}}]`))
	if r, err := ParseFile(wtPath, nil); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Source != SourceWindTerm {
		t.Fatalf("ParseFile(WindTerm) = %+v, err=%v", r, err)
	}

	tbPath := filepath.Join(dir, "tabby.yml")
	writeFixture(t, tbPath, []byte("profiles:\n- type: ssh\n  name: tb\n  options: { host: 10.9.0.6, port: 22, user: root }\n"))
	if r, err := ParseFile(tbPath, nil); err != nil || len(r.Candidates) != 1 || r.Candidates[0].Source != SourceTabby {
		t.Fatalf("ParseFile(Tabby flow) = %+v, err=%v", r, err)
	}

	// 3. Unrecognized file, unrelated package.json, missing file, directory, and >16MB file must return OS-neutral errors.
	badTxt := filepath.Join(dir, "notes.txt")
	writeFixture(t, badTxt, []byte("just some random notes without any ssh directives"))
	if _, err := ParseFile(badTxt, nil); err == nil {
		t.Fatal("expected ParseFile(notes.txt) to fail")
	} else {
		assertNoOSNames(t, "unknown format err", err.Error())
	}

	pkgJSON := filepath.Join(dir, "package.json")
	writeFixture(t, pkgJSON, []byte(`{"name":"demo-app","version":"1.0.0"}`))
	if _, err := ParseFile(pkgJSON, nil); err == nil {
		t.Fatal("expected ParseFile(package.json) to fail")
	} else {
		assertNoOSNames(t, "package.json err", err.Error())
	}

	if _, err := ParseFile(dir, nil); err == nil {
		t.Fatal("expected ParseFile(dir) to fail")
	} else {
		assertNoOSNames(t, "dir err", err.Error())
	}

	if _, err := ParseFile(filepath.Join(dir, "missing.conf"), nil); err == nil {
		t.Fatal("expected ParseFile(missing) to fail")
	} else {
		assertNoOSNames(t, "missing err", err.Error())
	}

	oversized := filepath.Join(dir, "huge.conf")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxImportFileSize + 1024); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if _, err := ParseFile(oversized, nil); err == nil {
		t.Fatal("expected ParseFile(>16MB) to fail")
	} else {
		if !strings.Contains(err.Error(), "16MB") {
			t.Fatalf("expected 16MB error message, got %q", err.Error())
		}
		assertNoOSNames(t, "oversized err", err.Error())
	}

	// Verify ScanLocal also gracefully skips >16MB file with a neutral warning and no OOM.
	scanHome := t.TempDir()
	hugeMoba := filepath.Join(scanHome, "AppData", "Roaming", "MobaXterm", "MobaXterm.ini")
	if err := os.MkdirAll(filepath.Dir(hugeMoba), 0o755); err != nil {
		t.Fatal(err)
	}
	hf, err := os.Create(hugeMoba)
	if err != nil {
		t.Fatal(err)
	}
	_ = hf.Truncate(MaxImportFileSize + 1)
	_ = hf.Close()

	scanRes := ScanLocal(ScanEnv{
		HomeDir: scanHome,
		ReadPuTTYFn: func() ([]PuTTYSession, error) {
			return nil, errors.New("simulated registry error on Windows 11")
		},
	}, nil)
	if len(scanRes.Warnings) != 2 {
		t.Fatalf("expected 2 neutral warnings (oversized + PuTTY read failure), got %+v", scanRes.Warnings)
	}
	for _, w := range scanRes.Warnings {
		assertNoOSNames(t, "ScanLocal warning", w)
	}
}

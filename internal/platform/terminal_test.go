package platform

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuildSSHArgsSafeAndRejectsInjection(t *testing.T) {
	validCases := []struct {
		alias string
		want  []string
	}{
		{
			alias: "prod-bastion",
			want:  []string{"--", "prod-bastion"},
		},
		{
			alias: "deploy@10.0.1.25",
			want:  []string{"--", "deploy@10.0.1.25"},
		},
		{
			alias: "deploy@10.0.1.25:2222",
			want:  []string{"-p", "2222", "--", "deploy@10.0.1.25"},
		},
		{
			alias: "ops@[2001:db8::1]:2200",
			want:  []string{"-p", "2200", "--", "ops@2001:db8::1"},
		},
		{
			alias: "ops@[2001:db8::1]",
			want:  []string{"--", "ops@2001:db8::1"},
		},
	}

	for _, tc := range validCases {
		got, err := BuildSSHArgs(tc.alias)
		if err != nil {
			t.Fatalf("BuildSSHArgs(%q) unexpected error: %v", tc.alias, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("BuildSSHArgs(%q) = %v, want %v", tc.alias, got, tc.want)
		}
	}

	maliciousCases := []string{
		"",
		"-oProxyCommand=touch /tmp/pwn",
		"-V",
		"user@-oProxyCommand=id:22",
		"prod; rm -rf /",
		"prod&&whoami",
		"prod|cat /etc/passwd",
		"prod$(id)",
		"prod`id`",
		"prod\"quote",
		"prod'quote",
		"prod\ninjected",
		"prod\x00null",
		"host:99999",
		"host:0",
		"@host",
		"user@",
	}

	for _, bad := range maliciousCases {
		if got, err := BuildSSHArgs(bad); err == nil {
			t.Errorf("BuildSSHArgs(%q) succeeded with %v; expected rejection!", bad, got)
		}
		if err := OpenInTerminal(bad); err == nil {
			t.Errorf("OpenInTerminal(%q) expected validation error", bad)
		}
	}
}

func TestDetectTerminalsAndSettingsPersistence(t *testing.T) {
	opts := DetectTerminals()
	if len(opts) < 2 {
		t.Fatalf("expected at least auto + custom terminal options, got %+v", opts)
	}
	if opts[0].ID != TerminalAuto || opts[len(opts)-1].ID != TerminalCustom {
		t.Fatalf("expected first=auto and last=custom, got %+v", opts)
	}

	settingsFile := filepath.Join(t.TempDir(), "settings.json")
	defCfg, err := LoadTerminalConfig(settingsFile)
	if err != nil || defCfg.AppID != TerminalAuto {
		t.Fatalf("missing settings file should return auto, got %+v err=%v", defCfg, err)
	}

	if err := SaveTerminalConfig(settingsFile, TerminalConfig{AppID: TerminalCustom}); err == nil {
		t.Fatal("expected error when saving custom terminal with empty path")
	}

	want := TerminalConfig{AppID: TerminalCustom, CustomPath: "/Applications/Ghostty.app"}
	if err := SaveTerminalConfig(settingsFile, want); err != nil {
		t.Fatalf("SaveTerminalConfig error: %v", err)
	}
	got, err := LoadTerminalConfig(settingsFile)
	if err != nil || got != want {
		t.Fatalf("LoadTerminalConfig = (%+v, %v), want %+v", got, err, want)
	}
}

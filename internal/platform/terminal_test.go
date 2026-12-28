package platform

import (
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

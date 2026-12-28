package core

import (
	"context"
	"errors"
	"sync"
	"testing"
)

type fakeLoader struct {
	hosts []HostEntry
}

func (f *fakeLoader) LoadHosts() ([]HostEntry, error) {
	return append([]HostEntry(nil), f.hosts...), nil
}

func (f *fakeLoader) Resolve(alias string) (HostEntry, error) {
	for _, h := range f.hosts {
		if h.Alias == alias {
			return h, nil
		}
	}
	return HostEntry{}, errors.New("not found")
}

type fakeBackend struct {
	mu        sync.Mutex
	connected map[string]bool
	failNext  error
}

func (b *fakeBackend) Name() string { return "fake" }

func (b *fakeBackend) Connect(ctx context.Context, host HostEntry, prompter AuthPrompter, creds CredStore) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failNext != nil {
		err := b.failNext
		b.failNext = nil
		return err
	}
	if b.connected == nil {
		b.connected = make(map[string]bool)
	}
	b.connected[host.Alias] = true
	return nil
}

func (b *fakeBackend) Disconnect(ctx context.Context, host HostEntry) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.connected, host.Alias)
	return nil
}

func (b *fakeBackend) Check(ctx context.Context, host HostEntry) (ConnStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.connected[host.Alias] {
		return ConnStatus{Alias: host.Alias, State: StateConnected, Backend: "fake"}, nil
	}
	return ConnStatus{Alias: host.Alias, State: StateDisconnected, Backend: "fake"}, nil
}

func (b *fakeBackend) CloseAll(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.connected = make(map[string]bool)
	return nil
}

func TestParseAdhocSpec(t *testing.T) {
	cases := []struct {
		in       string
		wantUser string
		wantHost string
		wantPort int
		wantErr  bool
	}{
		{"example.com", "", "example.com", 22, false},
		{"ubuntu@10.0.0.5", "ubuntu", "10.0.0.5", 22, false},
		{"root@10.0.0.5:2222", "root", "10.0.0.5", 2222, false},
		{"ssh://admin@[::1]:2200", "admin", "::1", 2200, false},
		{"", "", "", 0, true},
		{"host:99999", "", "", 0, true},
		{"bad host", "", "", 0, true},
	}
	for _, tc := range cases {
		got, err := ParseAdhocSpec(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseAdhocSpec(%q) expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseAdhocSpec(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got.User != tc.wantUser || got.HostName != tc.wantHost || got.Port != tc.wantPort {
			t.Errorf("ParseAdhocSpec(%q) = %+v, want user=%q host=%q port=%d", tc.in, got, tc.wantUser, tc.wantHost, tc.wantPort)
		}
	}
}

func TestManagerLifecycle(t *testing.T) {
	loader := &fakeLoader{
		hosts: []HostEntry{
			{Alias: "alpha", HostName: "10.0.0.1", User: "dev", Port: 22, Source: "ssh_config"},
			{Alias: "beta", HostName: "10.0.0.2", User: "ops", Port: 22, Source: "ssh_config"},
		},
	}
	backend := &fakeBackend{}
	mgr := NewManager(loader, backend, nil, nil)

	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Connect(context.Background(), "beta"); err != nil {
		t.Fatal(err)
	}
	snap := mgr.Snapshot()
	if len(snap) != 2 || snap[0].Host.Alias != "beta" || snap[0].Status.State != StateConnected {
		t.Fatalf("expected connected host beta sorted first, got %+v", snap)
	}
	if _, err := mgr.AddAdhoc("root@192.168.1.9:2200"); err != nil {
		t.Fatal(err)
	}
	if len(mgr.Snapshot()) != 3 {
		t.Fatalf("expected 3 hosts after adhoc add")
	}
	if err := mgr.DisconnectAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, hv := range mgr.Snapshot() {
		if hv.Status.State != StateDisconnected {
			t.Fatalf("expected all disconnected, got %+v", hv)
		}
	}
}

type adhocControlLoader struct {
	controlPath string
}

func (l *adhocControlLoader) LoadHosts() ([]HostEntry, error) { return nil, nil }

func (l *adhocControlLoader) Resolve(alias string) (HostEntry, error) {
	return HostEntry{
		Alias:         alias,
		HostName:      "192.168.65.139",
		User:          "gpu",
		Port:          22,
		ControlMaster: "auto",
		ControlPath:   l.controlPath,
		Source:        "adhoc",
	}, nil
}

type captureBackend struct {
	fakeBackend
	lastConnected HostEntry
}

func (b *captureBackend) Connect(ctx context.Context, host HostEntry, prompter AuthPrompter, creds CredStore) error {
	b.lastConnected = host
	return b.fakeBackend.Connect(ctx, host, prompter, creds)
}

func TestAdhocInheritsResolvedControlPath(t *testing.T) {
	wantCP := "/tmp/controlmasters/gpu@192.168.65.139:22"
	loader := &adhocControlLoader{controlPath: wantCP}
	backend := &captureBackend{}
	mgr := NewManager(loader, backend, nil, nil)

	entry, err := mgr.AddAdhoc("gpu@192.168.65.139")
	if err != nil {
		t.Fatal(err)
	}
	if entry.ControlPath != wantCP || entry.Source != "adhoc" {
		t.Fatalf("AddAdhoc did not inherit ControlPath: %+v", entry)
	}
	if err := mgr.Connect(context.Background(), entry.Alias); err != nil {
		t.Fatal(err)
	}
	if backend.lastConnected.ControlPath != wantCP {
		t.Fatalf("Connect passed ControlPath=%q, want %q", backend.lastConnected.ControlPath, wantCP)
	}
}

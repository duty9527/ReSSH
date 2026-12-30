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

type fakeHostStore struct {
	fakeLoader
}

func (s *fakeHostStore) SaveHost(entry HostEntry) error {
	if entry.HostName == "" {
		return errors.New("主机地址不能为空")
	}
	if entry.Alias == "" {
		entry.Alias = entry.HostName
	}
	entry.Source = "managed"
	for i := range s.hosts {
		if s.hosts[i].Alias == entry.Alias {
			s.hosts[i] = entry
			return nil
		}
	}
	s.hosts = append(s.hosts, entry)
	return nil
}

func (s *fakeHostStore) DeleteHost(alias string) error {
	out := s.hosts[:0]
	for _, h := range s.hosts {
		if h.Alias != alias {
			out = append(out, h)
		}
	}
	s.hosts = out
	return nil
}

func TestManagerSaveAndDeleteManagedHost(t *testing.T) {
	store := &fakeHostStore{}
	backend := &fakeBackend{}
	mgr := NewManager(store, backend, nil, nil)

	if mgr.CanManageHosts() {
		t.Fatal("expected CanManageHosts() false before SetHostStore")
	}
	if err := mgr.SaveHost(HostEntry{Alias: "dev", HostName: "10.0.0.8"}); err == nil {
		t.Fatal("expected error when saving without HostStore")
	}

	mgr.SetHostStore(store)
	if !mgr.CanManageHosts() {
		t.Fatal("expected CanManageHosts() true after SetHostStore")
	}

	if err := mgr.SaveHost(HostEntry{Alias: "dev", HostName: "10.0.0.8", User: "root", Port: 2222}); err != nil {
		t.Fatalf("SaveHost create failed: %v", err)
	}
	snap := mgr.Snapshot()
	if len(snap) != 1 || snap[0].Host.Alias != "dev" || snap[0].Host.Port != 2222 || snap[0].Host.Source != "managed" {
		t.Fatalf("unexpected snapshot after create: %+v", snap)
	}

	// Update existing managed host
	if err := mgr.SaveHost(HostEntry{Alias: "dev", HostName: "10.0.0.9", User: "ops", Port: 22}); err != nil {
		t.Fatalf("SaveHost update failed: %v", err)
	}
	snap = mgr.Snapshot()
	if len(snap) != 1 || snap[0].Host.HostName != "10.0.0.9" || snap[0].Host.User != "ops" {
		t.Fatalf("unexpected snapshot after update: %+v", snap)
	}

	// Connect then DeleteHost should disconnect and remove
	if err := mgr.Connect(context.Background(), "dev"); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	if err := mgr.DeleteHost(context.Background(), "dev"); err != nil {
		t.Fatalf("DeleteHost failed: %v", err)
	}
	if len(mgr.Snapshot()) != 0 {
		t.Fatalf("expected empty snapshot after delete, got %+v", mgr.Snapshot())
	}
	st, _ := backend.Check(context.Background(), HostEntry{Alias: "dev"})
	if st.State != StateDisconnected {
		t.Fatalf("expected deleted host disconnected, got %+v", st)
	}
}

type reconcilingCredStore struct {
	mu         sync.Mutex
	items      map[string]map[CredKind]string
	reconciled [][]HostEntry
}

func (s *reconcilingCredStore) Get(alias string, kind CredKind) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.items[alias][kind]
	return v, ok, nil
}

func (s *reconcilingCredStore) Set(alias string, kind CredKind, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items == nil {
		s.items = make(map[string]map[CredKind]string)
	}
	if s.items[alias] == nil {
		s.items[alias] = make(map[CredKind]string)
	}
	s.items[alias][kind] = value
	return nil
}

func (s *reconcilingCredStore) Delete(alias string, kind CredKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items[alias], kind)
	return nil
}

func (s *reconcilingCredStore) DeleteAll(alias string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, alias)
	return nil
}

func (s *reconcilingCredStore) Has(alias string, kind CredKind) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.items[alias][kind]
	return ok
}

func (s *reconcilingCredStore) ReconcileHosts(hosts []HostEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]HostEntry(nil), hosts...)
	s.reconciled = append(s.reconciled, cp)
	for _, h := range hosts {
		if h.Alias == "prod" {
			if s.items == nil {
				s.items = make(map[string]map[CredKind]string)
			}
			if s.items[h.Alias] == nil {
				s.items[h.Alias] = make(map[CredKind]string)
			}
			s.items[h.Alias][CredPassword] = "migrated"
		}
	}
}

func TestManagerRefreshHostsReconcilesCredsBeforeEmit(t *testing.T) {
	loader := &fakeLoader{
		hosts: []HostEntry{
			{Alias: "prod", HostName: "10.0.0.5", User: "root", Port: 22, Source: "managed"},
		},
	}
	creds := &reconcilingCredStore{}
	mgr := NewManager(loader, &fakeBackend{}, creds, nil)

	var gotSnapshots [][]HostView
	unsub := mgr.Subscribe(func(views []HostView) {
		gotSnapshots = append(gotSnapshots, views)
	})
	defer unsub()

	if err := mgr.RefreshHosts(); err != nil {
		t.Fatalf("RefreshHosts: %v", err)
	}
	if len(creds.reconciled) != 1 || len(creds.reconciled[0]) != 1 || creds.reconciled[0][0].Alias != "prod" {
		t.Fatalf("expected ReconcileHosts called with prod, got %+v", creds.reconciled)
	}
	if len(gotSnapshots) != 1 || len(gotSnapshots[0]) != 1 || !gotSnapshots[0][0].HasSavedPass {
		t.Fatalf("expected emitted snapshot to see migrated HasSavedPass=true before emit, got %+v", gotSnapshots)
	}
}

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Manager coordinates host discovery, backend connection lifecycle, credentials, and UI listeners.
type Manager struct {
	mu       sync.RWMutex
	loader   HostLoader
	store    HostStore
	backend  Backend
	creds    CredStore
	prompter AuthPrompter

	configHosts []HostEntry
	adhocHosts  []HostEntry
	statuses    map[string]ConnStatus
	cancels     map[string]context.CancelFunc

	subMu       sync.RWMutex
	nextSubID   int
	subscribers map[int]func([]HostView)
}

// NewManager creates a Manager. prompter and creds may be nil for headless/test usage.
func NewManager(loader HostLoader, backend Backend, creds CredStore, prompter AuthPrompter) *Manager {
	return &Manager{
		loader:      loader,
		backend:     backend,
		creds:       creds,
		prompter:    prompter,
		statuses:    make(map[string]ConnStatus),
		cancels:     make(map[string]context.CancelFunc),
		subscribers: make(map[int]func([]HostView)),
	}
}

// SetPrompter updates the interactive authentication prompter (e.g. once UI is ready).
func (m *Manager) SetPrompter(p AuthPrompter) {
	m.mu.Lock()
	m.prompter = p
	m.mu.Unlock()
}

// SetHostStore configures optional persistent storage for managed hosts created via UI.
func (m *Manager) SetHostStore(s HostStore) {
	m.mu.Lock()
	m.store = s
	m.mu.Unlock()
}

// CanManageHosts reports whether a persistent HostStore is configured.
func (m *Manager) CanManageHosts() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.store != nil
}

// SaveHost persists a managed SSH host and refreshes the host list.
func (m *Manager) SaveHost(entry HostEntry) error {
	m.mu.RLock()
	store := m.store
	m.mu.RUnlock()
	if store == nil {
		return errors.New("主机存储不可用")
	}
	if err := store.SaveHost(entry); err != nil {
		return err
	}
	return m.RefreshHosts()
}

// RenameHost updates an existing managed host, atomically renaming oldAlias to entry.Alias
// when changed, disconnecting the old session, migrating saved credentials, and refreshing hosts.
func (m *Manager) RenameHost(ctx context.Context, oldAlias string, entry HostEntry) error {
	m.mu.RLock()
	store := m.store
	creds := m.creds
	m.mu.RUnlock()
	if store == nil {
		return errors.New("主机存储不可用")
	}

	oldAlias = strings.TrimSpace(oldAlias)
	targetAlias := strings.TrimSpace(entry.Alias)
	if targetAlias == "" {
		if parsed, err := ParseAdhocSpec(strings.TrimSpace(entry.HostName)); err == nil && parsed.HostName != "" {
			targetAlias = parsed.HostName
		} else {
			targetAlias = strings.TrimSpace(entry.HostName)
		}
	}
	if oldAlias == "" || oldAlias == targetAlias {
		return m.SaveHost(entry)
	}

	if ctx == nil {
		ctx = context.Background()
	}
	_ = m.Disconnect(ctx, oldAlias)

	if renamer, ok := store.(HostRenamer); ok {
		if err := renamer.RenameHost(oldAlias, entry); err != nil {
			return err
		}
	} else {
		if err := store.SaveHost(entry); err != nil {
			return err
		}
		if err := store.DeleteHost(oldAlias); err != nil {
			return err
		}
	}

	if creds != nil && targetAlias != "" {
		for _, kind := range []CredKind{CredPassword, CredPassphrase, CredTOTPSecret} {
			val, ok, err := creds.Get(oldAlias, kind)
			if err != nil || !ok || val == "" {
				continue
			}
			if setErr := creds.Set(targetAlias, kind, val); setErr == nil {
				_ = creds.Delete(oldAlias, kind)
			}
		}
	}

	m.mu.Lock()
	delete(m.statuses, oldAlias)
	m.mu.Unlock()
	return m.RefreshHosts()
}

// DeleteHost disconnects and deletes a managed SSH host, then refreshes the host list.
func (m *Manager) DeleteHost(ctx context.Context, alias string) error {
	m.mu.RLock()
	store := m.store
	m.mu.RUnlock()
	if store == nil {
		return errors.New("主机存储不可用")
	}
	_ = m.Disconnect(ctx, alias)
	if err := store.DeleteHost(alias); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.statuses, alias)
	m.mu.Unlock()
	return m.RefreshHosts()
}

// BackendName returns the active backend identifier.
func (m *Manager) BackendName() string {
	if m.backend == nil {
		return ""
	}
	return m.backend.Name()
}

// Subscribe registers a listener invoked whenever host list or status changes.
// Returns an unsubscribe function.
func (m *Manager) Subscribe(fn func([]HostView)) func() {
	m.subMu.Lock()
	id := m.nextSubID
	m.nextSubID++
	m.subscribers[id] = fn
	m.subMu.Unlock()

	return func() {
		m.subMu.Lock()
		delete(m.subscribers, id)
		m.subMu.Unlock()
	}
}

func (m *Manager) emit() {
	snapshot := m.Snapshot()
	m.subMu.RLock()
	fns := make([]func([]HostView), 0, len(m.subscribers))
	for _, fn := range m.subscribers {
		fns = append(fns, fn)
	}
	m.subMu.RUnlock()

	for _, fn := range fns {
		fn(snapshot)
	}
}

// RefreshHosts reloads hosts from HostLoader while preserving ad-hoc entries and known statuses.
func (m *Manager) RefreshHosts() error {
	if m.loader == nil {
		return nil
	}
	hosts, err := m.loader.LoadHosts()
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.configHosts = hosts
	for _, h := range hosts {
		if _, ok := m.statuses[h.Alias]; !ok {
			m.statuses[h.Alias] = ConnStatus{
				Alias:   h.Alias,
				State:   StateDisconnected,
				Backend: m.BackendName(),
			}
		}
	}
	creds := m.creds
	m.mu.Unlock()

	if reconciler, ok := creds.(interface{ ReconcileHosts([]HostEntry) }); ok {
		reconciler.ReconcileHosts(hosts)
	}

	m.emit()
	return nil
}

// RefreshStatuses checks live status of every known host via the backend.
func (m *Manager) RefreshStatuses(ctx context.Context) {
	if m.backend == nil {
		return
	}
	hosts := m.allHosts()
	var wg sync.WaitGroup
	updates := make(map[string]ConnStatus, len(hosts))
	var upMu sync.Mutex

	for _, h := range hosts {
		h := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := m.backend.Check(ctx, h)
			if err != nil {
				st = ConnStatus{
					Alias:   h.Alias,
					State:   StateDisconnected,
					Backend: m.backend.Name(),
				}
			}
			if st.Alias == "" {
				st.Alias = h.Alias
			}
			if st.Backend == "" {
				st.Backend = m.backend.Name()
			}
			upMu.Lock()
			updates[h.Alias] = st
			upMu.Unlock()
		}()
	}
	wg.Wait()

	m.mu.Lock()
	for alias, st := range updates {
		cur := m.statuses[alias]
		// Do not clobber an in-flight connect attempt with stale disconnected poll.
		if (cur.State == StateConnecting || cur.State == StateWaitingAuth) && st.State == StateDisconnected {
			continue
		}
		// Keep last error detail if still disconnected after a failed connect.
		if cur.State == StateError && st.State == StateDisconnected {
			continue
		}
		if st.State == StateConnected && st.ConnectedAt.IsZero() {
			if !cur.ConnectedAt.IsZero() {
				st.ConnectedAt = cur.ConnectedAt
			} else {
				st.ConnectedAt = time.Now()
			}
		}
		m.statuses[alias] = st
	}
	m.mu.Unlock()
	m.emit()
}

// AddAdhoc parses a target spec like "user@host:2222" or "host" and adds it to the list.
// When a HostLoader is present, it also inherits ~/.ssh/config defaults (e.g. Host * ControlPath)
// so external CLI `ssh` commands reuse the exact same ControlMaster socket.
func (m *Manager) AddAdhoc(spec string) (HostEntry, error) {
	entry, err := ParseAdhocSpec(spec)
	if err != nil {
		return HostEntry{}, err
	}
	entry = m.resolveHost(entry)
	m.mu.Lock()
	exists := false
	for i, h := range m.adhocHosts {
		if h.Alias == entry.Alias {
			m.adhocHosts[i] = entry
			exists = true
			break
		}
	}
	if !exists {
		m.adhocHosts = append(m.adhocHosts, entry)
	}
	if _, ok := m.statuses[entry.Alias]; !ok {
		m.statuses[entry.Alias] = ConnStatus{
			Alias:   entry.Alias,
			State:   StateDisconnected,
			Backend: m.BackendName(),
		}
	}
	m.mu.Unlock()
	m.emit()
	return entry, nil
}

// RemoveAdhoc removes an ad-hoc entry (disconnecting it first if needed).
func (m *Manager) RemoveAdhoc(ctx context.Context, alias string) error {
	_ = m.Disconnect(ctx, alias)
	m.mu.Lock()
	filtered := m.adhocHosts[:0]
	for _, h := range m.adhocHosts {
		if h.Alias != alias {
			filtered = append(filtered, h)
		}
	}
	m.adhocHosts = filtered
	delete(m.statuses, alias)
	m.mu.Unlock()
	m.emit()
	return nil
}

// Connect establishes a multiplexed master connection for the given host alias.
func (m *Manager) Connect(ctx context.Context, alias string) error {
	if m.backend == nil {
		return errors.New("backend unavailable")
	}
	host, ok := m.findHost(alias)
	if !ok {
		return fmt.Errorf("unknown host: %s", alias)
	}
	host = m.resolveHost(host)

	m.mu.Lock()
	if prevCancel, exists := m.cancels[alias]; exists {
		prevCancel()
	}
	connCtx, cancel := context.WithCancel(ctx)
	m.cancels[alias] = cancel
	prompter := m.prompter
	creds := m.creds
	m.statuses[alias] = ConnStatus{
		Alias:   alias,
		State:   StateConnecting,
		Backend: m.backend.Name(),
		Detail:  "连接中",
	}
	m.mu.Unlock()
	m.emit()

	wrappedPrompter := &statusPrompter{
		mgr:   m,
		inner: prompter,
	}

	err := m.backend.Connect(connCtx, host, wrappedPrompter, creds)

	m.mu.Lock()
	delete(m.cancels, alias)
	m.mu.Unlock()
	cancel()

	if err != nil {
		state := StateError
		detail := err.Error()
		if errors.Is(err, context.Canceled) {
			state = StateDisconnected
			detail = ""
		}
		m.mu.Lock()
		m.statuses[alias] = ConnStatus{
			Alias:   alias,
			State:   state,
			Backend: m.backend.Name(),
			Detail:  detail,
		}
		m.mu.Unlock()
		m.emit()
		return err
	}

	st, checkErr := m.backend.Check(context.Background(), host)
	if checkErr != nil || st.State != StateConnected {
		st = ConnStatus{
			Alias:       alias,
			State:       StateConnected,
			Backend:     m.backend.Name(),
			ConnectedAt: time.Now(),
		}
	}
	if st.ConnectedAt.IsZero() {
		st.ConnectedAt = time.Now()
	}
	if st.Alias == "" {
		st.Alias = alias
	}
	if st.Backend == "" {
		st.Backend = m.backend.Name()
	}

	m.mu.Lock()
	m.statuses[alias] = st
	m.mu.Unlock()
	m.emit()
	return nil
}

// Disconnect closes the active master connection or cancels an in-flight connection.
func (m *Manager) Disconnect(ctx context.Context, alias string) error {
	m.mu.Lock()
	if cancel, ok := m.cancels[alias]; ok {
		cancel()
		delete(m.cancels, alias)
	}
	m.mu.Unlock()

	host, ok := m.findHost(alias)
	if !ok {
		host = HostEntry{Alias: alias}
	} else {
		host = m.resolveHost(host)
	}

	var err error
	if m.backend != nil {
		err = m.backend.Disconnect(ctx, host)
	}

	m.mu.Lock()
	m.statuses[alias] = ConnStatus{
		Alias:   alias,
		State:   StateDisconnected,
		Backend: m.BackendName(),
	}
	m.mu.Unlock()
	m.emit()
	return err
}

// DisconnectAll tears down all active connections cleanly.
func (m *Manager) DisconnectAll(ctx context.Context) error {
	m.mu.Lock()
	for alias, cancel := range m.cancels {
		cancel()
		delete(m.cancels, alias)
	}
	m.mu.Unlock()

	var err error
	if m.backend != nil {
		err = m.backend.CloseAll(ctx)
	}

	m.mu.Lock()
	for alias := range m.statuses {
		m.statuses[alias] = ConnStatus{
			Alias:   alias,
			State:   StateDisconnected,
			Backend: m.BackendName(),
		}
	}
	m.mu.Unlock()
	m.emit()
	return err
}

// ClearCredentials deletes all saved secrets for alias.
func (m *Manager) ClearCredentials(alias string) error {
	if m.creds == nil {
		return nil
	}
	if err := m.creds.DeleteAll(alias); err != nil {
		return err
	}
	m.emit()
	return nil
}

// SaveCredential stores a single credential item (e.g. TOTP secret) and notifies subscribers.
func (m *Manager) SaveCredential(alias string, kind CredKind, value string) error {
	if m.creds == nil {
		return errors.New("credential store unavailable")
	}
	if err := m.creds.Set(alias, kind, value); err != nil {
		return err
	}
	m.emit()
	return nil
}

// DeleteCredential deletes a single credential item (e.g. CredTOTPSecret) for alias
// without removing other credentials such as passwords or key passphrases.
func (m *Manager) DeleteCredential(alias string, kind CredKind) error {
	if m.creds == nil {
		return nil
	}
	if err := m.creds.Delete(alias, kind); err != nil {
		return err
	}
	m.emit()
	return nil
}

// Snapshot returns an immutable sorted list of HostView for UI rendering.
func (m *Manager) Snapshot() []HostView {
	m.mu.RLock()
	hosts := make([]HostEntry, 0, len(m.configHosts)+len(m.adhocHosts))
	seen := make(map[string]struct{}, len(m.configHosts)+len(m.adhocHosts))
	for _, h := range m.configHosts {
		seen[h.Alias] = struct{}{}
		hosts = append(hosts, h)
	}
	for _, h := range m.adhocHosts {
		if _, dup := seen[h.Alias]; !dup {
			hosts = append(hosts, h)
		}
	}
	statuses := make(map[string]ConnStatus, len(m.statuses))
	for k, v := range m.statuses {
		statuses[k] = v
	}
	creds := m.creds
	backendName := m.BackendName()
	m.mu.RUnlock()

	out := make([]HostView, 0, len(hosts))
	for _, h := range hosts {
		st, ok := statuses[h.Alias]
		if !ok {
			st = ConnStatus{Alias: h.Alias, State: StateDisconnected, Backend: backendName}
		}
		hv := HostView{
			Host:   h,
			Status: st,
		}
		if creds != nil {
			hv.HasSavedPass = creds.Has(h.Alias, CredPassword)
			hv.HasSavedTOTP = creds.Has(h.Alias, CredTOTPSecret)
			hv.HasSavedKeyPass = creds.Has(h.Alias, CredPassphrase)
		}
		out = append(out, hv)
	}

	sort.SliceStable(out, func(i, j int) bool {
		// Connected and connecting hosts float to the top; keep config order within group.
		ri := stateRank(out[i].Status.State)
		rj := stateRank(out[j].Status.State)
		if ri != rj {
			return ri < rj
		}
		return false
	})
	return out
}

func stateRank(s ConnState) int {
	switch s {
	case StateConnected:
		return 0
	case StateWaitingAuth, StateConnecting:
		return 1
	case StateError:
		return 2
	default:
		return 3
	}
}

func (m *Manager) allHosts() []HostEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]HostEntry, 0, len(m.configHosts)+len(m.adhocHosts))
	out = append(out, m.configHosts...)
	out = append(out, m.adhocHosts...)
	return out
}

func (m *Manager) resolveHost(h HostEntry) HostEntry {
	if m.loader == nil {
		return h
	}
	resolved, err := m.loader.Resolve(h.Alias)
	if err != nil {
		return h
	}
	if h.Source == "adhoc" {
		resolved.Alias = h.Alias
		resolved.Source = "adhoc"
		if h.HostName != "" {
			resolved.HostName = h.HostName
		}
		if h.User != "" {
			resolved.User = h.User
		}
		if hasExplicitAliasPort(h.Alias) || resolved.Port <= 0 {
			resolved.Port = h.EffectivePort()
		}
	}
	return resolved
}

func hasExplicitAliasPort(alias string) bool {
	s := strings.TrimSpace(alias)
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		s = s[idx+1:]
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		return end >= 0 && end+1 < len(s) && s[end+1] == ':'
	}
	return strings.Count(s, ":") == 1
}

func (m *Manager) findHost(alias string) (HostEntry, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, h := range m.configHosts {
		if h.Alias == alias {
			return h, true
		}
	}
	for _, h := range m.adhocHosts {
		if h.Alias == alias {
			return h, true
		}
	}
	return HostEntry{}, false
}

// ParseAdhocSpec parses "[user@]host[:port]" or "ssh://[user@]host[:port]".
func ParseAdhocSpec(raw string) (HostEntry, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "ssh://")
	if s == "" {
		return HostEntry{}, errors.New("主机地址不能为空")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return HostEntry{}, errors.New("主机地址不能包含空白字符")
	}

	var user, hostPort string
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		user = s[:idx]
		hostPort = s[idx+1:]
	} else {
		hostPort = s
	}
	if hostPort == "" {
		return HostEntry{}, errors.New("缺少主机名")
	}

	host := hostPort
	port := 22
	if strings.HasPrefix(hostPort, "[") {
		h, p, err := net.SplitHostPort(hostPort)
		if err == nil {
			host = h
			portNum, convErr := strconv.Atoi(p)
			if convErr != nil || portNum < 1 || portNum > 65535 {
				return HostEntry{}, errors.New("端口号无效")
			}
			port = portNum
		} else {
			host = strings.Trim(hostPort, "[]")
		}
	} else if strings.Count(hostPort, ":") == 1 {
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil {
			return HostEntry{}, errors.New("主机端口格式错误")
		}
		portNum, convErr := strconv.Atoi(p)
		if convErr != nil || portNum < 1 || portNum > 65535 {
			return HostEntry{}, errors.New("端口号无效")
		}
		host = h
		port = portNum
	}

	if host == "" {
		return HostEntry{}, errors.New("缺少主机名")
	}

	alias := host
	if user != "" {
		alias = user + "@" + alias
	}
	if port != 22 {
		alias = fmt.Sprintf("%s:%d", alias, port)
	}

	return HostEntry{
		Alias:    alias,
		HostName: host,
		User:     user,
		Port:     port,
		Source:   "adhoc",
	}, nil
}

type statusPrompter struct {
	mgr   *Manager
	inner AuthPrompter
}

func (p *statusPrompter) Prompt(ctx context.Context, req AuthRequest) (AuthResponse, error) {
	p.mgr.mu.Lock()
	cur := p.mgr.statuses[req.HostAlias]
	cur.Alias = req.HostAlias
	cur.State = StateWaitingAuth
	cur.Detail = "等待验证"
	p.mgr.statuses[req.HostAlias] = cur
	p.mgr.mu.Unlock()
	p.mgr.emit()

	if p.inner == nil {
		return AuthResponse{Approved: false}, errors.New("no interactive prompter available")
	}
	return p.inner.Prompt(ctx, req)
}

func (p *statusPrompter) Notify(hostAlias string, kind AuthKind, message string, url string) {
	p.mgr.mu.Lock()
	cur := p.mgr.statuses[hostAlias]
	cur.Alias = hostAlias
	cur.State = StateWaitingAuth
	cur.Detail = message
	if url != "" {
		cur.AuthURL = url
	}
	p.mgr.statuses[hostAlias] = cur
	p.mgr.mu.Unlock()
	p.mgr.emit()

	if p.inner != nil {
		p.inner.Notify(hostAlias, kind, message, url)
	}
}

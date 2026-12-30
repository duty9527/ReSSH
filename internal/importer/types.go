package importer

import "ssh-continue/internal/core"

// MaxImportFileSize caps single imported/scanned configuration files at 16 MiB to prevent OOM.
const MaxImportFileSize = 16 * 1024 * 1024

// SourceID identifies a third-party SSH client or configuration format.
type SourceID string

const (
	SourceXshell     SourceID = "xshell"
	SourceMobaXterm  SourceID = "mobaxterm"
	SourcePuTTY      SourceID = "putty"
	SourceFinalShell SourceID = "finalshell"
	SourceTabby      SourceID = "tabby"
	SourceWindTerm   SourceID = "windterm"
	SourceSecureCRT  SourceID = "securecrt"
	SourceOpenSSH    SourceID = "openssh"
)

// SourceDisplayName returns the human-readable, OS-neutral display name for a SourceID.
func SourceDisplayName(id SourceID) string {
	switch id {
	case SourceXshell:
		return "Xshell"
	case SourceMobaXterm:
		return "MobaXterm"
	case SourcePuTTY:
		return "PuTTY"
	case SourceFinalShell:
		return "FinalShell"
	case SourceTabby:
		return "Tabby"
	case SourceWindTerm:
		return "WindTerm"
	case SourceSecureCRT:
		return "SecureCRT"
	case SourceOpenSSH:
		return "OpenSSH"
	default:
		return string(id)
	}
}

// Candidate represents one discovered SSH host candidate ready for user review and import.
type Candidate struct {
	ID           string         `json:"id"`
	Source       SourceID       `json:"source"`
	SourceName   string         `json:"source_name"`
	OriginName   string         `json:"origin_name"`
	OriginPath   string         `json:"origin_path,omitempty"`
	Entry        core.HostEntry `json:"entry"`
	SkippedKey   bool           `json:"skipped_key"`
	Warning      string         `json:"warning,omitempty"`
	Conflict     bool           `json:"conflict"`
	Duplicate    bool           `json:"duplicate"`
	ConflictNote string         `json:"conflict_note,omitempty"`
}

// SourceSummary summarizes discovered candidates per source tool.
type SourceSummary struct {
	ID     SourceID `json:"id"`
	Name   string   `json:"name"`
	Count  int      `json:"count"`
	Origin string   `json:"origin,omitempty"`
}

// ScanResult holds all discovered SSH candidates, per-source summaries, and non-fatal warnings.
type ScanResult struct {
	Sources    []SourceSummary `json:"sources"`
	Candidates []Candidate     `json:"candidates"`
	Warnings   []string        `json:"warnings,omitempty"`
}

// PuTTYSession holds non-secret connection attributes read from a PuTTY session registry key.
type PuTTYSession struct {
	Name          string
	HostName      string
	UserName      string
	Port          int
	Protocol      string
	PublicKeyFile string
}

// ScanEnv configures directory roots and test-isolation hooks for ScanLocal.
// When HomeDir is non-empty and ReadPuTTYFn is nil, real host directories and
// registry keys are strictly never accessed.
type ScanEnv struct {
	HomeDir         string
	AppDataDir      string
	LocalAppDataDir string
	DocumentsDir    string
	OS              string
	ReadPuTTYFn     func() ([]PuTTYSession, error)
}

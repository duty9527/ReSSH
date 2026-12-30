package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b   string
		want   int
		wantOK bool
	}{
		{"0.1.0", "0.2.0", -1, true},
		{"v0.1.0", "v0.1.0", 0, true},
		{"V0.2.0", "0.1.9", 1, true},
		{"0.1.0", "0.1.1", -1, true},
		{"0.1.0", "1.0.0", -1, true},
		{"1.0.0-beta.1", "1.0.0", -1, true},
		{"1.0.0-alpha.2", "1.0.0-alpha.10", -1, true},
		{"1.0.0-1", "1.0.0-alpha", -1, true},
		{"1.0.0+build.1", "1.0.0+build.2", 0, true},
		{"0.2", "0.2.0", 0, true},
		{"dev", "0.2.0", 0, false},
		{"0.1.0", "not-a-ver", 0, false},
	}

	for _, tc := range cases {
		got, ok := CompareVersions(tc.a, tc.b)
		if ok != tc.wantOK || got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestFormatVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"0.1.0", "v0.1.0"},
		{"v0.1.0", "v0.1.0"},
		{"V1.2.3", "v1.2.3"},
		{"dev", "dev"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := FormatVersion(tc.in); got != tc.want {
			t.Fatalf("FormatVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCheckerDetectsNewerReleaseFromRedirect(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Location", "/duty9527/ReSSH/releases/tag/v0.2.0")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	chk := NewChecker(srv.URL + "/duty9527/ReSSH/releases/latest")
	res, err := chk.Check(context.Background(), "0.1.0")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !res.HasUpdate || res.NoRelease {
		t.Fatalf("expected HasUpdate=true NoRelease=false, got %+v", res)
	}
	if res.CurrentVersion != "v0.1.0" || res.LatestVersion != "v0.2.0" {
		t.Fatalf("unexpected versions: %+v", res)
	}
	wantURL := srv.URL + "/duty9527/ReSSH/releases/tag/v0.2.0"
	if res.ReleaseURL != wantURL {
		t.Fatalf("ReleaseURL = %q, want %q", res.ReleaseURL, wantURL)
	}
	if gotUA != "ReSSH/0.1.0" {
		t.Fatalf("User-Agent = %q, want ReSSH/0.1.0", gotUA)
	}
}

func TestCheckerUpToDate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/duty9527/ReSSH/releases/tag/v0.1.0")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	chk := NewChecker(srv.URL + "/duty9527/ReSSH/releases/latest")
	res, err := chk.Check(context.Background(), "0.1.0")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if res.HasUpdate || res.NoRelease {
		t.Fatalf("expected up-to-date result, got %+v", res)
	}
	if res.LatestVersion != "v0.1.0" {
		t.Fatalf("LatestVersion = %q, want v0.1.0", res.LatestVersion)
	}
}

func TestCheckerHandlesNoReleasesYet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/duty9527/ReSSH/releases")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	chk := NewChecker(srv.URL + "/duty9527/ReSSH/releases/latest")
	res, err := chk.Check(context.Background(), "0.1.0")
	if err != nil {
		t.Fatalf("expected nil error when repo has no releases yet, got %v", err)
	}
	if res.HasUpdate || !res.NoRelease {
		t.Fatalf("expected HasUpdate=false NoRelease=true, got %+v", res)
	}
}

func TestCheckerFollowsRepoRenameRedirectToTag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old/ReSSH/releases/latest":
			w.Header().Set("Location", "/duty9527/ReSSH/releases/latest")
			w.WriteHeader(http.StatusMovedPermanently)
		case "/duty9527/ReSSH/releases/latest":
			w.Header().Set("Location", "/duty9527/ReSSH/releases/tag/v1.0.0")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	chk := NewChecker(srv.URL + "/old/ReSSH/releases/latest")
	res, err := chk.Check(context.Background(), "v0.9.0")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if !res.HasUpdate || res.LatestVersion != "v1.0.0" {
		t.Fatalf("unexpected result after repo rename redirect: %+v", res)
	}
}

func TestCheckerHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	chk := NewChecker(srv.URL + "/duty9527/ReSSH/releases/latest")
	_, err := chk.Check(context.Background(), "0.1.0")
	if err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("expected HTTP 503 error, got %v", err)
	}
}

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
)

func TestOpenExistingLiveProfileDoesNotCreateProfile(t *testing.T) {
	base := t.TempDir()
	if _, _, err := openExistingLiveProfile(base); err == nil {
		t.Fatal("opened a missing live profile")
	}
	if _, err := os.Lstat(filepath.Join(base, profile.InstallationFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspection created installation identity: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, string(profile.Live))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspection created live profile directory: %v", err)
	}
}

func TestOpenExistingLiveProfileRequiresExistingLiveIdentity(t *testing.T) {
	base := t.TempDir()
	if _, _, err := profile.Open(base, profile.Fixture); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openExistingLiveProfile(base); err == nil {
		t.Fatal("fixture-only runtime created/opened a live profile")
	}
	if _, err := os.Lstat(filepath.Join(base, string(profile.Live))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspection created live profile directory: %v", err)
	}

	want, wantDir, err := profile.Open(base, profile.Live)
	if err != nil {
		t.Fatal(err)
	}
	got, gotDir, err := openExistingLiveProfile(base)
	if err != nil {
		t.Fatal(err)
	}
	if got != want || gotDir != wantDir {
		t.Fatalf("inspected profile = %+v at %s, want %+v at %s", got, gotDir, want, wantDir)
	}
}

//go:build windows

package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestOfflinePEIdentityReadSpeedAndMicrosoftMetadata(t *testing.T) {
	// Test on a real signed Windows binary (outside System32 skip check by calling readOfflinePEIdentity directly).
	target := `C:\Windows\explorer.exe`
	if _, err := os.Stat(target); err != nil {
		t.Skip("explorer.exe not found")
	}
	start := time.Now()
	id := readOfflinePEIdentity(target)
	elapsed := time.Since(start)
	if !strings.Contains(strings.ToLower(id.CompanyName), "microsoft") {
		t.Fatalf("expected Microsoft in explorer.exe CompanyName, got %+v", id)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("offline PE identity took too long (%v); must stay fast and offline", elapsed)
	}

	// Verify cache hits are near-instant.
	cache := NewPEIdentityCache()
	_ = cache.Lookup(target)
	t0 := time.Now()
	hit := cache.Lookup(target)
	if !strings.Contains(strings.ToLower(hit.CompanyName), "microsoft") {
		t.Fatalf("cache hit mismatch: %+v", hit)
	}
	if time.Since(t0) > 20*time.Millisecond {
		t.Fatalf("cached lookup too slow: %v", time.Since(t0))
	}
}

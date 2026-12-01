//go:build windows

package main

import (
	"testing"
	"unsafe"
)

func TestMibIfRow2Offsets(t *testing.T) {
	var row mibIfRow2
	if got := unsafe.Sizeof(row); got != 1352 {
		t.Fatalf("sizeof(mibIfRow2) = %d, want 1352", got)
	}
	if got := unsafe.Offsetof(row.InOctets); got != 1208 {
		t.Fatalf("offsetof(InOctets) = %d, want 1208", got)
	}
	if got := unsafe.Offsetof(row.InUcastPkts); got != 1216 {
		t.Fatalf("offsetof(InUcastPkts) = %d, want 1216", got)
	}
	if got := unsafe.Offsetof(row.OutOctets); got != 1280 {
		t.Fatalf("offsetof(OutOctets) = %d, want 1280", got)
	}
	if tx, rx := queryIfOctets(0); tx != 0 || rx != 0 {
		t.Fatalf("queryIfOctets(0) = (%d, %d), want (0, 0)", tx, rx)
	}
}

func TestSncLiveConfigLayout(t *testing.T) {
	var cfg SncLiveConfig
	if got := unsafe.Sizeof(cfg); got != 68 {
		t.Fatalf("sizeof(SncLiveConfig) = %d, want 68 (must match snc_env_guard.c)", got)
	}
	if got := unsafe.Offsetof(cfg.PhysIfIndex); got != 64 {
		t.Fatalf("offsetof(PhysIfIndex) = %d, want 64", got)
	}
}

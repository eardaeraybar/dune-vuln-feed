package main

import "testing"

func TestEnvFallsBackToOldName(t *testing.T) {
	t.Setenv("DUNE_READ_CONNS", "")
	t.Setenv("VULNFEED_READ_CONNS", "3")
	if got := envInt("DUNE_READ_CONNS", 8); got != 3 {
		t.Fatalf("old name: got %d, want 3", got)
	}
	t.Setenv("DUNE_READ_CONNS", "5")
	if got := envInt("DUNE_READ_CONNS", 8); got != 5 {
		t.Fatalf("new name must win: got %d, want 5", got)
	}
}

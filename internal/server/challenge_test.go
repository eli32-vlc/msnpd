package server

import "testing"

func TestSolveMSNP11Challenge(t *testing.T) {
	got := solveMSNP11Challenge("PROD0090YUAUV{2B", "YMM8C_H7KCQ2S_KL", "22940274951814684551")
	want := "ffeb4c3cf93db6a4b708b246baade0d9"
	if got != want {
		t.Fatalf("MSNP11 challenge response %q, want %q", got, want)
	}
}

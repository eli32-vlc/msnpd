package server

import "testing"

func TestSolveMSNP11Challenge(t *testing.T) {
	got := solveMSNP11Challenge("PROD0090YUAUV{2B", "YMM8C_H7KCQ2S_KL", "22940274951814684551")
	want := "ffeb4c3cf93db6a4b708b246baade0d9"
	if got != want {
		t.Fatalf("MSNP11 challenge response %q, want %q", got, want)
	}
}

func TestSolveMSNP15Challenge(t *testing.T) {
	vectors := []struct{ challenge, want string }{
		{"11533365622852247127", "f086d1ded067186deca8dba2231602cf"},
		{"13038318816579321232", "3b25f5aab8143dd9a47971541666ae0e"},
		{"13676118092332012962", "e9ccbb3e90fabb047bad055f1d025cde"},
	}
	for _, vector := range vectors {
		got := solveMSNP11Challenge("PROD0113H11T8$X_", "RG@XY*28Q5QHS%Q5", vector.challenge)
		if got != vector.want {
			t.Fatalf("MSNP15 challenge response %q, want %q", got, vector.want)
		}
	}
}

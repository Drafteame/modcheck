package vuln

import (
	"math"
	"testing"
)

func TestCalculateCVSS31(t *testing.T) {
	// Test vectors verified against the FIRST CVSS v3.1 Calculator:
	// https://www.first.org/cvss/calculator/3.1
	tests := []struct {
		name   string
		vector string
		want   float64
	}{
		{
			name:   "critical: all high network no auth",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			want:   9.8,
		},
		{
			name:   "critical: scope changed all high",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			want:   10.0,
		},
		{
			name:   "high: network low priv",
			vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
			want:   8.8,
		},
		{
			name:   "medium: local attack low impact",
			vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L",
			want:   5.3,
		},
		{
			name:   "low: physical high complexity",
			vector: "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
			want:   1.6,
		},
		{
			name:   "zero: no impact",
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			want:   0.0,
		},
		{
			name:   "scope changed high C only",
			vector: "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:N/A:N",
			want:   5.9, // FIRST calculator verified
		},
		{
			name:   "local low complexity user required",
			vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
			want:   4.4, // FIRST calculator verified
		},
		{
			name:   "CVSS 3.0 prefix also accepted",
			vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			want:   9.8,
		},
		{
			name:   "scope changed with low PR",
			vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
			want:   6.4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CalculateCVSS31(tt.vector)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if math.Abs(got-tt.want) > 0.05 {
				t.Errorf("CalculateCVSS31(%s) = %.1f, want %.1f", tt.vector, got, tt.want)
			}
		})
	}
}

func TestCalculateCVSS31_Invalid(t *testing.T) {
	tests := []struct {
		name   string
		vector string
	}{
		{"not a CVSS vector", "not-a-vector"},
		{"CVSS v2 format", "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
		{"missing metrics", "CVSS:3.1/AV:N"},
		{"invalid AV value", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		{"empty string", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := CalculateCVSS31(tt.vector)
			if err == nil {
				t.Errorf("expected error for vector %q, got nil", tt.vector)
			}
		})
	}
}

func TestCvssRoundUp(t *testing.T) {
	tests := []struct {
		input float64
		want  float64
	}{
		{0.0, 0.0},
		{4.0, 4.0},
		{4.02, 4.1},
		{4.05, 4.1},
		{4.10, 4.1},
		{4.94, 5.0},
		{9.95, 10.0},
	}

	for _, tt := range tests {
		got := cvssRoundUp(tt.input)
		if math.Abs(got-tt.want) > 0.001 {
			t.Errorf("cvssRoundUp(%f) = %f, want %f", tt.input, got, tt.want)
		}
	}
}

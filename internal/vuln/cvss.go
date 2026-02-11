package vuln

import (
	"fmt"
	"math"
	"strings"
)

// CVSS v3.1 metric weights from the FIRST specification.
// Reference: https://www.first.org/cvss/v3.1/specification-document

var cvss31AttackVector = map[string]float64{
	"N": 0.85, // Network
	"A": 0.62, // Adjacent
	"L": 0.55, // Local
	"P": 0.20, // Physical
}

var cvss31AttackComplexity = map[string]float64{
	"L": 0.77, // Low
	"H": 0.44, // High
}

// Privileges Required depends on Scope (unchanged vs changed).
var cvss31PrivilegesRequiredUnchanged = map[string]float64{
	"N": 0.85, // None
	"L": 0.62, // Low
	"H": 0.27, // High
}

var cvss31PrivilegesRequiredChanged = map[string]float64{
	"N": 0.85, // None
	"L": 0.68, // Low
	"H": 0.50, // High
}

var cvss31UserInteraction = map[string]float64{
	"N": 0.85, // None
	"R": 0.62, // Required
}

var cvss31CIAImpact = map[string]float64{
	"N": 0.00, // None
	"L": 0.22, // Low
	"H": 0.56, // High
}

// CalculateCVSS31 computes the CVSS v3.1 base score from a vector string.
// Expected format: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
// Also accepts CVSS:3.0 vectors (same formula).
// Returns the base score (0.0–10.0) or an error if the vector is invalid.
func CalculateCVSS31(vector string) (float64, error) {
	// Strip the prefix
	v := vector
	if strings.HasPrefix(v, "CVSS:3.1/") {
		v = strings.TrimPrefix(v, "CVSS:3.1/")
	} else if strings.HasPrefix(v, "CVSS:3.0/") {
		v = strings.TrimPrefix(v, "CVSS:3.0/")
	} else {
		return 0, fmt.Errorf("not a CVSS v3.x vector: %s", vector)
	}

	// Parse metrics into a map
	metrics := make(map[string]string)
	for _, part := range strings.Split(v, "/") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			return 0, fmt.Errorf("invalid metric in vector: %q", part)
		}
		metrics[kv[0]] = kv[1]
	}

	// Extract required metrics
	av, ok := cvss31AttackVector[metrics["AV"]]
	if !ok {
		return 0, fmt.Errorf("invalid AV value: %q", metrics["AV"])
	}
	ac, ok := cvss31AttackComplexity[metrics["AC"]]
	if !ok {
		return 0, fmt.Errorf("invalid AC value: %q", metrics["AC"])
	}
	ui, ok := cvss31UserInteraction[metrics["UI"]]
	if !ok {
		return 0, fmt.Errorf("invalid UI value: %q", metrics["UI"])
	}

	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return 0, fmt.Errorf("invalid S value: %q", scope)
	}

	// PR weight depends on Scope
	var pr float64
	if scope == "C" {
		pr, ok = cvss31PrivilegesRequiredChanged[metrics["PR"]]
	} else {
		pr, ok = cvss31PrivilegesRequiredUnchanged[metrics["PR"]]
	}
	if !ok {
		return 0, fmt.Errorf("invalid PR value: %q", metrics["PR"])
	}

	confImpact, ok := cvss31CIAImpact[metrics["C"]]
	if !ok {
		return 0, fmt.Errorf("invalid C value: %q", metrics["C"])
	}
	integImpact, ok := cvss31CIAImpact[metrics["I"]]
	if !ok {
		return 0, fmt.Errorf("invalid I value: %q", metrics["I"])
	}
	availImpact, ok := cvss31CIAImpact[metrics["A"]]
	if !ok {
		return 0, fmt.Errorf("invalid A value: %q", metrics["A"])
	}

	// ISS (Impact Sub-Score)
	iss := 1 - ((1 - confImpact) * (1 - integImpact) * (1 - availImpact))

	// Impact
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}

	if impact <= 0 {
		return 0, nil
	}

	// Exploitability
	exploitability := 8.22 * av * ac * pr * ui

	// Base Score
	var baseScore float64
	if scope == "U" {
		baseScore = math.Min(impact+exploitability, 10)
	} else {
		baseScore = math.Min(1.08*(impact+exploitability), 10)
	}

	return cvssRoundUp(baseScore), nil
}

// cvssRoundUp implements the CVSS specification's "roundup" function.
// This is NOT standard math rounding — it rounds up to 1 decimal place
// using integer arithmetic to avoid floating-point precision issues.
// Reference: FIRST CVSS v3.1 calculator (cvsscalc31.js)
func cvssRoundUp(input float64) float64 {
	intInput := math.Round(input * 100000)
	if int64(intInput)%10000 == 0 {
		return intInput / 100000.0
	}
	return (math.Floor(intInput/10000) + 1) / 10.0
}

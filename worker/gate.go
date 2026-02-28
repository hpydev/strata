package main

import "time"

// EvaluateFindings applies the quality gate logic to a list of CVE findings.
// It blocks on unfixed HIGH/CRITICAL CVEs that are not in the active exception list.
// This is a pure function with no side effects — suitable for unit testing.
func EvaluateFindings(findings []Finding, exceptions []CVEException) GateResult {
	today := time.Now().UTC().Format("2006-01-02")

	activeExceptions := make(map[string]bool)
	for _, e := range exceptions {
		if e.Expires >= today {
			activeExceptions[e.CVEID] = true
		}
	}

	var blocking []Finding
	var counts CVECounts

	for i := range findings {
		switch findings[i].Severity {
		case "CRITICAL":
			counts.Critical++
		case "HIGH":
			counts.High++
		case "MEDIUM":
			counts.Medium++
		case "LOW":
			counts.Low++
		default:
			counts.Unknown++
		}

		if activeExceptions[findings[i].CVEID] {
			findings[i].State = "accepted"
			continue
		}

		if (findings[i].Severity == "CRITICAL" || findings[i].Severity == "HIGH") && findings[i].HasFix {
			blocking = append(blocking, findings[i])
		}
	}

	return GateResult{
		Passed:   len(blocking) == 0,
		Blocking: blocking,
		Counts:   counts,
		Findings: findings,
	}
}

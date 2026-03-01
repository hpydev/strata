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

// EvaluateGateReport performs package-level gate evaluation and returns a full GateReport.
// It consolidates findings into package actions, applies package-level exceptions,
// and determines whether the gate passes or fails.
func EvaluateGateReport(buildID, amiID string, findings []Finding, exceptions []PackageException, doc *SBOMDocument) GateReport {
	today := time.Now().UTC().Format("2006-01-02")

	// Step 1: Build active exception map keyed by "type:name".
	activeExceptions := make(map[string]PackageException)
	for _, exc := range exceptions {
		if exc.Expires >= today {
			activeExceptions[exc.ExceptionKey()] = exc
		}
	}

	// Step 2: Count all findings by severity.
	var counts CVECounts
	for _, f := range findings {
		switch f.Severity {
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
	}

	// Step 3: Consolidate findings into package actions.
	actions := ConsolidateFindings(findings, doc)

	// Build a lookup from CVE ID to finding indices for updating state.
	cveFindingIdx := make(map[string][]int)
	for i, f := range findings {
		cveFindingIdx[f.CVEID] = append(cveFindingIdx[f.CVEID], i)
	}

	// Step 4: Apply package-level exceptions to actions.
	var appliedExceptions []AppliedPackageException
	for i := range actions {
		key := actions[i].PackageType + ":" + actions[i].PackageName
		exc, matched := activeExceptions[key]
		if !matched {
			continue
		}

		actions[i].Excepted = true
		excID := exc.ID
		actions[i].ExceptionID = &excID
		actions[i].Blocking = false

		// Count CVEs covered and mark CVE states as "excepted".
		cvesCovered := 0
		for mi := range actions[i].Modules {
			for ci := range actions[i].Modules[mi].CVEs {
				actions[i].Modules[mi].CVEs[ci].State = "excepted"
				cvesCovered++

				// Update corresponding findings to "accepted".
				cveID := actions[i].Modules[mi].CVEs[ci].ID
				for _, idx := range cveFindingIdx[cveID] {
					findings[idx].State = "accepted"
				}
			}
		}

		appliedExceptions = append(appliedExceptions, AppliedPackageException{
			ID:          exc.ID,
			PackageType: exc.PackageType,
			PackageName: exc.PackageName,
			Reason:      exc.Reason,
			Expires:     exc.Expires,
			Reviewer:    exc.Reviewer,
			CVEsCovered: cvesCovered,
		})
	}

	// Step 5: Determine pass/fail.
	passed := true
	for _, a := range actions {
		if a.Blocking {
			passed = false
			break
		}
	}

	// Step 6: Build and return GateReport.
	return GateReport{
		BuildID:           buildID,
		AMIID:             amiID,
		Timestamp:         time.Now().UTC().Format(time.RFC3339),
		Passed:            passed,
		Actions:           actions,
		Counts:            counts,
		Findings:          findings,
		AppliedExceptions: appliedExceptions,
	}
}


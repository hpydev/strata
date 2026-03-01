package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
)

var (
	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("12"))
	successStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("10"))
	errorStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("9"))
	dimStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	boxStyle     = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("12")).
			Padding(0, 1)
)

// selectPendingReview shows a list of pending reviews and lets the user pick one.
func selectPendingReview(pending []PendingReview) (*PendingReview, error) {
	if len(pending) == 0 {
		fmt.Println(dimStyle.Render("No pending reviews found."))
		os.Exit(0)
	}

	var options []huh.Option[int]
	for i, pr := range pending {
		label := fmt.Sprintf("%s  |  %d blocking CVEs  |  waiting %s",
			pr.WorkflowID,
			pr.ReviewStatus.BlockingCVEs,
			formatWaitTime(pr.ReviewStatus.WaitingSince),
		)
		options = append(options, huh.NewOption(label, i))
	}

	var selected int
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[int]().
				Title(fmt.Sprintf("Pending Reviews (%d found)", len(pending))).
				Options(options...).
				Value(&selected),
		),
	)
	if err := form.Run(); err != nil {
		return nil, err
	}

	return &pending[selected], nil
}

// showGateReportSummary displays the gate report summary.
func showGateReportSummary(pr *PendingReview, report *GateReport) error {
	fmt.Println()
	fmt.Println(titleStyle.Render(fmt.Sprintf("--- AMI Pipeline Review: %s ---", pr.WorkflowID)))
	fmt.Println()
	fmt.Printf("  AMI:        %s\n", report.AMIID)
	fmt.Printf("  Build ID:   %s\n", report.BuildID)
	fmt.Printf("  Gate:       %s\n", gateStatusLabel(report.Passed))
	fmt.Printf("  Severity:   %s\n", formatCountsFromReport(report.Counts))
	fmt.Printf("  Packages:   %d total, %d blocking\n", len(report.Actions), countBlocking(report.Actions))
	fmt.Printf("  Waiting:    %s\n", formatWaitTime(pr.ReviewStatus.WaitingSince))

	if len(report.AppliedExceptions) > 0 {
		fmt.Printf("  Exceptions: %d already applied\n", len(report.AppliedExceptions))
	}
	fmt.Println()

	var viewDetails bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("View package details?").
				Value(&viewDetails),
		),
	)
	if err := form.Run(); err != nil {
		return err
	}

	if viewDetails {
		printPackageActions(report.Actions)
	}

	return nil
}

// printPackageActions prints a formatted display of package actions.
func printPackageActions(actions []PackageAction) {
	fmt.Println()
	for _, a := range actions {
		if !a.Blocking {
			continue // only show blocking packages in detail view
		}
		printPackageCard(a)
	}
}

// printPackageCard renders a single package action as a styled card.
func printPackageCard(a PackageAction) {
	var lines []string

	lines = append(lines, fmt.Sprintf("Package: %s (%s)  v%s",
		a.PackageName, a.PackageType, a.PackageVersion))

	// Module summary line
	var moduleParts []string
	for _, m := range a.Modules {
		moduleParts = append(moduleParts, fmt.Sprintf("%s %s (%d CVEs)",
			m.Name, m.Version, len(m.CVEs)))
	}
	if len(moduleParts) > 0 {
		lines = append(lines, fmt.Sprintf("Modules: %s", strings.Join(moduleParts, ", ")))
	}

	// Severity summary
	lines = append(lines, fmt.Sprintf("Severity: %s", formatSeverityCounts(a.SeverityCounts)))

	// Fix status
	fixParts := []string{}
	if a.HasFixable {
		fixParts = append(fixParts, "has fixable CVEs")
	}
	if a.HasUnfixable {
		fixParts = append(fixParts, "has unfixable CVEs")
	}
	if len(fixParts) > 0 {
		lines = append(lines, fmt.Sprintf("Fix: %s", strings.Join(fixParts, ", ")))
	}

	if a.UpdateHint != "" {
		lines = append(lines, fmt.Sprintf("Update: %s", a.UpdateHint))
	}

	content := strings.Join(lines, "\n")
	fmt.Println(boxStyle.Render(content))
	fmt.Println()
}

// chooseAction asks the user to accept or cancel.
func chooseAction() (string, error) {
	var action string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("What would you like to do?").
				Options(
					huh.NewOption("Accept risk (add exceptions and promote AMI)", "accept"),
					huh.NewOption("Cancel (stop pipeline)", "cancel"),
				).
				Value(&action),
		),
	)
	if err := form.Run(); err != nil {
		return "", err
	}
	return action, nil
}

// walkThroughPackages walks the reviewer through each blocking package for accept/skip decisions.
func walkThroughPackages(actions []PackageAction) ([]PackageExceptionEntry, error) {
	fmt.Println()
	fmt.Println(titleStyle.Render("--- Accept Risk: Walk through each blocking package ---"))
	fmt.Println()

	var exceptions []PackageExceptionEntry
	defaultExpiry := time.Now().AddDate(0, 3, 0).Format("2006-01-02") // 90 days

	blocking := filterBlocking(actions)

	for _, a := range blocking {
		printPackageCard(a)

		var accept bool
		form := huh.NewForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("Accept risk for this package?").
					Value(&accept),
			),
		)
		if err := form.Run(); err != nil {
			return nil, err
		}

		if !accept {
			fmt.Println(dimStyle.Render("  Skipped."))
			fmt.Println()
			continue
		}

		var reason string
		var expiry string

		detailForm := huh.NewForm(
			huh.NewGroup(
				huh.NewInput().
					Title("Reason").
					Value(&reason).
					Validate(huh.ValidateNotEmpty()),
				huh.NewInput().
					Title(fmt.Sprintf("Expiry (YYYY-MM-DD, empty for %s)", defaultExpiry)).
					Value(&expiry),
			),
		)
		if err := detailForm.Run(); err != nil {
			return nil, err
		}

		if expiry == "" {
			expiry = defaultExpiry
		}

		// Auto-populate CVEs covered from the package's modules.
		var covered []CVECoverageEntry
		for _, m := range a.Modules {
			for _, cve := range m.CVEs {
				covered = append(covered, CVECoverageEntry{
					CVEID:          cve.ID,
					Severity:       cve.Severity,
					PackageVersion: m.Version,
					FixedVersion:   cve.FixedVersion,
					HasFix:         cve.HasFix,
				})
			}
		}

		exceptions = append(exceptions, PackageExceptionEntry{
			PackageType: a.PackageType,
			PackageName: a.PackageName,
			Reason:      reason,
			Expires:     expiry,
			CVEsCovered: covered,
		})

		fmt.Println(successStyle.Render(fmt.Sprintf("  Accepted %s (%d CVEs covered)", a.PackageName, len(covered))))
		fmt.Println()
	}

	return exceptions, nil
}

// collectCancellation prompts for a cancellation reason.
func collectCancellation() (string, error) {
	var reason string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Reason for cancellation").
				Value(&reason).
				Validate(huh.ValidateNotEmpty()),
		),
	)
	if err := form.Run(); err != nil {
		return "", err
	}
	return reason, nil
}

// confirmDecision shows a summary and asks for final confirmation.
func confirmDecision(action string, workflowID string, exceptions []PackageExceptionEntry, cancelReason string) (bool, error) {
	fmt.Println()
	fmt.Println(titleStyle.Render("--- Confirm ---"))
	fmt.Println()

	if action == "accept" {
		totalCVEs := 0
		for _, ex := range exceptions {
			totalCVEs += len(ex.CVEsCovered)
		}
		fmt.Printf("  Accepting %d packages (%d CVEs) for %s:\n", len(exceptions), totalCVEs, workflowID)
		for _, ex := range exceptions {
			fmt.Printf("    %s (%s) -- %s until %s (%d CVEs)\n",
				ex.PackageName, ex.PackageType, ex.Reason, ex.Expires, len(ex.CVEsCovered))
		}
	} else {
		fmt.Printf("  Cancelling %s: %s\n", workflowID, cancelReason)
	}
	fmt.Println()

	var confirm bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title(fmt.Sprintf("Send %s signal?", action)).
				Value(&confirm),
		),
	)
	if err := form.Run(); err != nil {
		return false, err
	}
	return confirm, nil
}

// --- Helpers ---

func gateStatusLabel(passed bool) string {
	if passed {
		return successStyle.Render("PASSED")
	}
	return errorStyle.Render("FAILED")
}

func formatCountsFromReport(c CVECounts) string {
	var parts []string
	if c.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%d Critical", c.Critical))
	}
	if c.High > 0 {
		parts = append(parts, fmt.Sprintf("%d High", c.High))
	}
	if c.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%d Medium", c.Medium))
	}
	if c.Low > 0 {
		parts = append(parts, fmt.Sprintf("%d Low", c.Low))
	}
	if c.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("%d Unknown", c.Unknown))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func formatSeverityCounts(counts map[string]int) string {
	var parts []string
	order := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
	for _, sev := range order {
		if n, ok := counts[sev]; ok && n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func countBlocking(actions []PackageAction) int {
	n := 0
	for _, a := range actions {
		if a.Blocking {
			n++
		}
	}
	return n
}

func filterBlocking(actions []PackageAction) []PackageAction {
	var blocking []PackageAction
	for _, a := range actions {
		if a.Blocking {
			blocking = append(blocking, a)
		}
	}
	return blocking
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "..."
}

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
)

// selectPendingReview shows a list of pending reviews and lets the user pick one.
func selectPendingReview(pending []PendingReview) (*PendingReview, error) {
	if len(pending) == 0 {
		fmt.Println(dimStyle.Render("No pending reviews found."))
		os.Exit(0)
	}

	var options []huh.Option[int]
	for i, pr := range pending {
		label := fmt.Sprintf("%s  |  %s  |  waiting %s",
			pr.WorkflowID,
			formatCounts(pr.GateResult),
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

// showSummary displays the review summary and optionally the CVE detail table.
func showSummary(pr *PendingReview, enriched []EnrichedFinding) error {
	fmt.Println()
	fmt.Println(titleStyle.Render(fmt.Sprintf("─── AMI Pipeline Review: %s ───", pr.WorkflowID)))
	fmt.Println()
	fmt.Printf("  AMI:       %s\n", pr.BuildContext.AMIID)
	fmt.Printf("  Build ID:  %s\n", pr.BuildContext.BuildID)
	fmt.Printf("  Blocking:  %d CVEs (%s)\n", len(pr.GateResult.Blocking), formatCounts(pr.GateResult))
	fmt.Printf("  Waiting:   %s\n", formatWaitTime(pr.ReviewStatus.WaitingSince))
	fmt.Println()

	var viewDetails bool
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewConfirm().
				Title("View blocking CVEs?").
				Value(&viewDetails),
		),
	)
	if err := form.Run(); err != nil {
		return err
	}

	if viewDetails {
		printCVETable(enriched)
	}

	return nil
}

// printCVETable prints a formatted table of enriched CVE findings.
func printCVETable(enriched []EnrichedFinding) {
	fmt.Println()

	// Header
	header := fmt.Sprintf("  %-18s %-10s %-20s %-12s %-10s %-15s %s",
		"CVE", "Severity", "Package", "Version", "Fix", "Installed via", "Location")
	fmt.Println(lipgloss.NewStyle().Bold(true).Render(header))
	fmt.Println(strings.Repeat("─", 110))

	for _, ef := range enriched {
		loc := ""
		if len(ef.DiskLocations) > 0 {
			loc = ef.DiskLocations[0]
			if len(loc) > 30 {
				loc = "..." + loc[len(loc)-27:]
			}
		}
		installedVia := ef.InstalledVia
		if installedVia == "" {
			installedVia = "-"
		}
		fix := ef.FixVersion
		if fix == "" {
			fix = "No fix"
		}

		sevStyle := lipgloss.NewStyle()
		switch strings.ToUpper(ef.Severity) {
		case "CRITICAL":
			sevStyle = sevStyle.Foreground(lipgloss.Color("9"))
		case "HIGH":
			sevStyle = sevStyle.Foreground(lipgloss.Color("208"))
		}

		fmt.Printf("  %-18s %s %-20s %-12s %-10s %-15s %s\n",
			ef.CVEID,
			sevStyle.Render(fmt.Sprintf("%-10s", ef.Severity)),
			truncateStr(ef.PackageName, 20),
			truncateStr(ef.PackageVersion, 12),
			truncateStr(fix, 10),
			truncateStr(installedVia, 15),
			loc,
		)
	}
	fmt.Println()
}

// chooseAction asks the user to accept or reject.
func chooseAction() (string, error) {
	var action string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewSelect[string]().
				Title("What would you like to do?").
				Options(
					huh.NewOption("Accept risk (add exceptions and promote AMI)", "accept"),
					huh.NewOption("Reject (stop pipeline)", "reject"),
				).
				Value(&action),
		),
	)
	if err := form.Run(); err != nil {
		return "", err
	}
	return action, nil
}

// walkThroughCVEs walks the reviewer through each blocking CVE for accept/skip decisions.
func walkThroughCVEs(enriched []EnrichedFinding) ([]ReviewException, map[string]bool, error) {
	fmt.Println()
	fmt.Println(titleStyle.Render("─── Accept Risk: Walk through each CVE ───"))
	fmt.Println()

	var exceptions []ReviewException
	accepted := make(map[string]bool)
	defaultExpiry := time.Now().AddDate(0, 3, 0).Format("2006-01-02") // 90 days

	for _, ef := range enriched {
		fmt.Printf("  %s (%s) — %s %s → %s\n",
			ef.CVEID, ef.Severity, ef.PackageName, ef.PackageVersion, ef.FixVersion)
		if ef.Description != "" {
			fmt.Printf("  %s\n", dimStyle.Render(truncateStr(ef.Description, 80)))
		}
		if ef.InstalledVia != "" {
			fmt.Printf("  Installed via: %s\n", ef.InstalledVia)
		}
		if len(ef.RequiredBy) > 0 {
			fmt.Printf("  Required by: %s\n", strings.Join(ef.RequiredBy, ", "))
		}
		fmt.Println()

		var accept bool
		var reason string
		var expiry string
		var persist bool

		form := huh.NewForm(
			huh.NewGroup(
				huh.NewConfirm().
					Title("Accept this CVE?").
					Value(&accept),
			),
		)
		if err := form.Run(); err != nil {
			return nil, nil, err
		}

		if !accept {
			accepted[ef.CVEID] = false
			continue
		}

		accepted[ef.CVEID] = true

		detailForm := huh.NewForm(
			huh.NewGroup(
				huh.NewInput().
					Title("Reason").
					Value(&reason).
					Validate(huh.ValidateNotEmpty()),
				huh.NewInput().
					Title(fmt.Sprintf("Expiry (YYYY-MM-DD, empty for %s)", defaultExpiry)).
					Value(&expiry),
				huh.NewConfirm().
					Title("Persist to exceptions.json?").
					Value(&persist),
			),
		)
		if err := detailForm.Run(); err != nil {
			return nil, nil, err
		}

		if expiry == "" {
			expiry = defaultExpiry
		}

		exceptions = append(exceptions, ReviewException{
			CVEID:   ef.CVEID,
			Reason:  reason,
			Expires: expiry,
			Persist: persist,
		})
	}

	return exceptions, accepted, nil
}

// collectRejection prompts for a rejection reason.
func collectRejection() (string, error) {
	var reason string
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("Reason for rejection").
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
func confirmDecision(action string, workflowID string, exceptions []ReviewException, rejectReason string) (bool, error) {
	fmt.Println()
	fmt.Println(titleStyle.Render("─── Confirm ───"))
	fmt.Println()

	if action == "accept" {
		fmt.Printf("  Accepting %d CVEs for %s:\n", len(exceptions), workflowID)
		for _, ex := range exceptions {
			persistLabel := "one-time"
			if ex.Persist {
				persistLabel = "persist"
			}
			fmt.Printf("    %s — %s until %s (%s)\n", ex.CVEID, ex.Reason, ex.Expires, persistLabel)
		}
	} else {
		fmt.Printf("  Rejecting %s: %s\n", workflowID, rejectReason)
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

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}

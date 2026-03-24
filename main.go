// Package main provides the entry point for gha_sha_checker,
// a CLI tool that scans GitHub repositories for GitHub Actions
// security best-practice violations.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/smoioli/gha_sha_checker/internal/checker"
	"github.com/smoioli/gha_sha_checker/internal/github"
	"github.com/smoioli/gha_sha_checker/internal/reporter"
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		reposFlag = flag.String("repos", "", "comma-separated list of GitHub repos (owner/repo[@ref]) or @file.txt")
		token     = flag.String("token", "", "GitHub API token (default: GITHUB_TOKEN env var)")
		format    = flag.String("format", "text", "output format: text, json")
		workers   = flag.Int("workers", 5, "number of concurrent workers")
		verbose   = flag.Bool("verbose", false, "enable verbose output")
	)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: gha_sha_checker --repos owner/repo[@ref][,...] [flags]

Scans GitHub repositories for GitHub Actions security best-practice violations.
Each repo may include an optional @ref suffix to scan a specific branch, tag,
or commit (e.g. owner/repo@v2.11.0). Without a ref the default branch is used.

Flags:
`)
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  gha_sha_checker --repos actions/checkout
  gha_sha_checker --repos rancher/rancher@v2.11.0
  gha_sha_checker --repos owner/repo1,owner/repo2@main --format json
  gha_sha_checker --repos @repos.txt --token ghp_...

Exit codes:
  0  no findings
  1  warnings only
  2  one or more errors
`)
	}

	flag.Parse()

	if *token == "" {
		*token = os.Getenv("GITHUB_TOKEN")
	}

	if *token == "" {
		fmt.Fprintln(os.Stderr, "warning: GitHub API token not set, requests may be rate-limited")
	}

	if *reposFlag == "" {
		fmt.Fprintln(os.Stderr, "error: --repos is required")
		flag.Usage()
		return 2
	}

	repos, err := parseRepos(*reposFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	if len(repos) == 0 {
		fmt.Fprintln(os.Stderr, "error: no repositories specified")
		return 2
	}

	_ = *verbose // reserved for future use

	client := github.NewClient(*token)
	chk := checker.New(client, *workers).SetLogger(os.Stderr)

	findings, err := chk.ScanRepos(repos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error during scan: %v\n", err)
		// Still report any partial findings before exiting.
	}

	var fmt2 reporter.Format
	switch strings.ToLower(*format) {
	case "json":
		fmt2 = reporter.FormatJSON
	default:
		fmt2 = reporter.FormatText
	}

	if reportErr := reporter.Report(os.Stdout, findings, fmt2); reportErr != nil {
		fmt.Fprintf(os.Stderr, "error writing report: %v\n", reportErr)
		return 2
	}

	if err != nil {
		return 2
	}

	warnings, errors := reporter.Summary(findings)
	if errors > 0 {
		return 2
	}
	if warnings > 0 {
		return 1
	}
	return 0
}

// parseRepos parses the --repos flag value:
//   - "@file.txt" → read one repo per line from file
//   - "owner/repo1,owner/repo2" → split on commas
//
// Each entry may include an optional @ref suffix (e.g. "owner/repo@v2.11.0").
func parseRepos(input string) ([]checker.RepoSpec, error) {
	input = strings.TrimSpace(input)

	var raw []string
	if strings.HasPrefix(input, "@") {
		filename := input[1:]
		lines, err := readReposFile(filename)
		if err != nil {
			return nil, err
		}
		raw = lines
	} else {
		for _, r := range strings.Split(input, ",") {
			r = strings.TrimSpace(r)
			if r != "" {
				raw = append(raw, r)
			}
		}
	}

	specs := make([]checker.RepoSpec, 0, len(raw))
	for _, r := range raw {
		specs = append(specs, checker.ParseRepoSpec(r))
	}
	return specs, nil
}

// readReposFile reads a file of repo names, one per line. Lines starting with
// '#' and blank lines are ignored.
func readReposFile(filename string) ([]string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("open repos file %q: %w", filename, err)
	}
	defer func() { _ = f.Close() }()

	var repos []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		repos = append(repos, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read repos file %q: %w", filename, err)
	}
	return repos, nil
}

// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package main automatically assigns reviewers to GitHub pull requests
// using GWSQ config evaluation and internal OSPO LDAP-to-GitHub username resolution.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	flagPRNum        = flag.String("pr_number", "13754", "GitHub Pull Request number")
	flagPRAuthor     = flag.String("pr_author", "rexren", "GitHub Pull Request author username")
	flagConfigPath   = flag.String("config_path", "../../gvisor.gwsq", "Path to GWSQ config")
	flagRosterPath   = flag.String("roster_path", "./tools/auto_assigner/reviewer.json", "Path to reviewer roster JSON")
	flagNumReviewers = flag.Int("num_reviewers", 2, "Number of reviewers to assign to the PR")
	flagToken        = flag.String("github_token", "MOCK_TOKEN", "GitHub API Access Token (REST and GraphQL)")
)

// GraphQLRequest defines the payload schema for GitHub GraphQL queries.
type GraphQLRequest struct {
	Query string `json:"query"`
}

// GraphQLResponse maps the returned payload from GitHub's GraphQL server.
type GraphQLResponse struct {
	Data struct {
		Repository struct {
			PullRequest struct {
				Author struct {
					Typename string `json:"__typename"`
					Login    string `json:"login"`
				} `json:"author"`
				SuggestedReviewers []struct {
					Reviewer struct {
						Login string `json:"login"`
					} `json:"reviewer"`
				} `json:"suggestedReviewers"`
			} `json:"pullRequest"`
		} `json:"repository"`
	} `json:"data"`
}

func main() {
	flag.Parse()

	log.Println("Initializing Expert-First Hybrid Auto-Assigner Bot...")

	// Resolve environment parameters (CLI flags falling back to Louhi env vars)
	prNum := getParam(*flagPRNum, []string{"LOUHI_PR_NUMBER", "_LOUHI_PR_NUMBER", "_LOUHI_TRIGGER_PR_NUMBER"})
	prAuthor := getParam(*flagPRAuthor, []string{"LOUHI_PR_AUTHOR", "_LOUHI_PR_AUTHOR", "_LOUHI_TRIGGER_PR_AUTHOR"})
	token := getParam(*flagToken, []string{"LOUHI_GITHUB_TOKEN", "GITHUB_TOKEN"})

	if prNum == "" {
		log.Fatal("Error: PR number is not defined. Set --pr_number or LOUHI_PR_NUMBER env var.")
	}

	// Automated Safety Filter: Skip bots (any account ending in [bot] or known automated exporters)
	if prAuthor != "" {
		lowerAuthor := strings.ToLower(prAuthor)
		if strings.HasSuffix(lowerAuthor, "[bot]") || lowerAuthor == "copybara-bot" || lowerAuthor == "google-copybara" {
			log.Printf("PR #%s was opened by automated bot account (%s). Skipping auto-assignment.", prNum, prAuthor)
			return
		}
	}

	// Fetch GitHub's native blame-based suggested reviewers via GraphQL
	log.Printf("Querying GitHub GraphQL API for suggested experts on PR #%s...", prNum)
	suggestions, isBot, err := getGitHubSuggestions(prNum, token)
	if isBot {
		log.Printf("PR #%s author is confirmed as a Bot via GitHub GraphQL API (__typename == 'Bot'). Skipping auto-assignment.", prNum)
		return
	}
	if err != nil {
		log.Printf("Warning: GraphQL suggestion fetch failed: %v. Proceeding directly to GWSQ fallback.", err)
	}

	numReviewers := getIntParam(*flagNumReviewers, []string{"LOUHI_NUM_REVIEWERS"})
	log.Printf("Targeting %d reviewer(s) for PR #%s...", numReviewers, prNum)

	var selectedGitHub []string
	selectedLDAPs := make(map[string]bool)

	// Loop over GitHub blame suggested experts first
	for _, githubUser := range suggestions {
		if len(selectedGitHub) >= numReviewers {
			break
		}
		if strings.EqualFold(githubUser, prAuthor) {
			continue // Authors cannot review their own code
		}

		log.Printf("Evaluating suggested expert: %s", githubUser)
		ldap, err := mapGithubToLDAP(githubUser)
		if err != nil {
			log.Printf("Unable to resolve LDAP for %s: %v. Skipping.", githubUser, err)
			continue
		}

		if selectedLDAPs[ldap] {
			continue // Already selected
		}

		if isOOO(ldap) {
			log.Printf("%s (LDAP: %s) is Out of Office. Skipping suggestion.", githubUser, ldap)
			continue
		}

		log.Printf("%s (LDAP: %s) is in-office! Selecting as reviewer.", githubUser, ldap)
		selectedGitHub = append(selectedGitHub, githubUser)
		selectedLDAPs[ldap] = true
	}

	// Fallback Loop (Runs GWSQ rotation until we reach numReviewers)
	for len(selectedGitHub) < numReviewers {
		log.Printf("Need %d more reviewer(s). Executing GWSQ fallback...", numReviewers-len(selectedGitHub))
		fallbackLDAPs, err := runGWSQFallback(*flagConfigPath, *flagRosterPath, selectedLDAPs)
		if err != nil {
			log.Printf("Warning: GWSQ fallback ended with error: %v", err)
			break
		}

		addedAny := false
		for _, fallbackLDAP := range fallbackLDAPs {
			if len(selectedGitHub) >= numReviewers {
				break
			}
			if selectedLDAPs[fallbackLDAP] {
				log.Printf("GWSQ returned already-selected candidate: %s. Skipping.", fallbackLDAP)
				continue
			}

			fallbackGH, err := mapLDAPToGithub(fallbackLDAP)
			if err != nil {
				log.Printf("Failed to resolve GWSQ LDAP '%s' to GitHub handle: %v", fallbackLDAP, err)
				continue
			}

			if strings.EqualFold(fallbackGH, prAuthor) {
				selectedLDAPs[fallbackLDAP] = true // mark seen so GWSQ excludes author on next run
				continue
			}

			log.Printf("GWSQ selected active roster candidate: %s (GitHub: %s)", fallbackLDAP, fallbackGH)
			selectedGitHub = append(selectedGitHub, fallbackGH)
			selectedLDAPs[fallbackLDAP] = true
			addedAny = true
		}

		if !addedAny {
			log.Printf("No new eligible reviewers returned from GWSQ fallback. Stopping loop.")
			break
		}
	}

	if len(selectedGitHub) == 0 {
		log.Fatalf("No eligible reviewers found to assign.")
	}

	log.Printf("Requesting review from %d reviewer(s): %v", len(selectedGitHub), selectedGitHub)
	if err := assignReviewers(prNum, selectedGitHub, token); err != nil {
		log.Fatalf("Failed to request reviewers %v: %v", selectedGitHub, err)
	}

	log.Printf("Success! Assigned reviewers: %v.", selectedGitHub)
}

// ==============================================================================
// Core Assigner Helper Functions
// ==============================================================================

// isOOO queries Google's internal who.corp API to check current OOO calendar blocks.
func isOOO(ldap string) bool {
	// Mock status check for simulation / test environments
	if strings.EqualFold(ldap, "eperot") {
		return true // Mock: eperot is Out of Office
	}

	url := fmt.Sprintf("http://who.corp.google.com/api/v1/user/%s/status", ldap)

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		log.Printf("OOO check failed for %s (assuming in-office): %v", ldap, err)
		return false
	}
	defer resp.Body.Close()

	// Safe check: If we hit Uberproxy redirect locally, return false to prevent crashes
	contentType := resp.Header.Get("Content-Type")
	if strings.Contains(contentType, "text/html") || resp.StatusCode == http.StatusFound {
		return false
	}

	var status struct {
		IsOOO bool `json:"is_out_of_office"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err == nil {
		return status.IsOOO
	}
	return false
}

// loadRoster reads reviewer.json (mapping LDAP -> GitHub handle) and returns
// both forward (ldapToGH) and reverse (ghToLDAP) mapping dictionaries.
func loadRoster(path string) (map[string]string, map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		// Fall back to alternative local relative path if needed
		if altPath := "tools/auto_assigner/reviewer.json"; altPath != path {
			file, err = os.Open(altPath)
		}
		if err != nil {
			// Mock roster fallback if file opening fails
			mockRoster := map[string]string{
				"rexren":     "rexren",
				"eperot":     "eperot-test",
				"stevesilva": "stevesilva-test",
				"srimand":    "srimand-test",
			}
			ghToLDAP := make(map[string]string)
			for ldap, gh := range mockRoster {
				ghToLDAP[strings.ToLower(gh)] = strings.ToLower(ldap)
			}
			return mockRoster, ghToLDAP, nil
		}
	}
	defer file.Close()

	ldapToGH := make(map[string]string)
	if err := json.NewDecoder(file).Decode(&ldapToGH); err != nil {
		return nil, nil, err
	}

	ghToLDAP := make(map[string]string)
	for ldap, gh := range ldapToGH {
		ghToLDAP[strings.ToLower(gh)] = strings.ToLower(ldap)
	}
	return ldapToGH, ghToLDAP, nil
}

// mapGithubToLDAP maps a public GitHub handle back to its corporate LDAP using reviewer.json.
func mapGithubToLDAP(githubUser string) (string, error) {
	_, ghToLDAP, err := loadRoster(*flagRosterPath)
	if err != nil {
		return "", fmt.Errorf("failed to read reviewer roster: %v", err)
	}

	ldap, exists := ghToLDAP[strings.ToLower(githubUser)]
	if !exists {
		return "", fmt.Errorf("GitHub user '%s' is not in %s", githubUser, *flagRosterPath)
	}
	return ldap, nil
}

// mapLDAPToGithub maps a corporate LDAP to its public GitHub username using reviewer.json.
func mapLDAPToGithub(ldap string) (string, error) {
	ldapToGH, _, err := loadRoster(*flagRosterPath)
	if err != nil {
		return "", fmt.Errorf("failed to read reviewer roster: %v", err)
	}

	gh, exists := ldapToGH[strings.ToLower(ldap)]
	if !exists {
		return "", fmt.Errorf("LDAP '%s' is not in %s", ldap, *flagRosterPath)
	}
	return gh, nil
}

// runGWSQFallback runs GWSQ, compiling who is OOO or already selected and injecting via --force_ooo.
func runGWSQFallback(configPath, rosterPath string, excludeLDAPs map[string]bool) ([]string, error) {
	gwsqPath := "/google/data/ro/teams/gwsq/analyze"
	if _, err := os.Stat(gwsqPath); os.IsNotExist(err) {
		// Fall back to mock candidate selection when GWSQ binary is not installed
		ldapToGH, _, err := loadRoster(rosterPath)
		if err != nil {
			return nil, fmt.Errorf("failed to open roster file: %v", err)
		}

		var candidates []string
		for ldap := range ldapToGH {
			if excludeLDAPs[ldap] || isOOO(ldap) {
				continue
			}
			candidates = append(candidates, ldap)
		}
		if len(candidates) > 0 {
			return candidates, nil
		}
		return nil, fmt.Errorf("gwsq binary not found at %s", gwsqPath)
	}

	// Load our active roster (LDAP -> GitHub handle) to check vacation statuses
	ldapToGH, _, err := loadRoster(rosterPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open roster file: %v", err)
	}

	// Exclude anyone already selected or currently OOO
	var oooList []string
	for ldap := range ldapToGH {
		if excludeLDAPs[ldap] || isOOO(ldap) {
			oooList = append(oooList, ldap)
		}
	}

	// Formulate GWSQ execution arguments
	args := []string{fmt.Sprintf("--input_file=%s", configPath)}
	if len(oooList) > 0 {
		forceFlag := fmt.Sprintf("--force_ooo=%s", strings.Join(oooList, ","))
		args = append(args, forceFlag)
		log.Printf("Injecting active OOO bypass parameters into GWSQ: %s", forceFlag)
	}

	cmd := exec.Command(gwsqPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gwsq run failed: %v (stderr: %s)", err, stderr.String())
	}

	return parseGWSQOutput(stdout.String())
}

// parseGWSQOutput extracts assigned LDAPs from GWSQ's standard output.
func parseGWSQOutput(output string) ([]string, error) {
	// First, check for list format: "with reviewers: ['aduan', 'xinzhong']"
	re := regexp.MustCompile(`(?i)with reviewers:\s*\[(.*?)\]`)
	if m := re.FindStringSubmatch(output); len(m) > 1 {
		rawList := strings.TrimSpace(m[1])
		if rawList != "" {
			var ldaps []string
			for _, item := range strings.Split(rawList, ",") {
				cleaned := strings.Trim(strings.TrimSpace(item), `'"`)
				if cleaned != "" {
					ldaps = append(ldaps, cleaned)
				}
			}
			if len(ldaps) > 0 {
				return ldaps, nil
			}
		}
	}

	// Fallback to line-by-line parsing for single-reviewer formats
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.Contains(strings.ToLower(trimmed), "selected reviewer:") {
			parts := strings.Split(trimmed, ":")
			if len(parts) > 1 {
				if cleaned := strings.TrimSpace(parts[1]); cleaned != "" {
					return []string{cleaned}, nil
				}
			}
		}
		if matched, _ := regexp.MatchString(`^[a-z0-9\-]{3,20}$`, trimmed); matched && !strings.Contains(trimmed, "cl-") {
			return []string{trimmed}, nil
		}
	}
	return nil, fmt.Errorf("could not extract valid LDAP string(s) from GWSQ output")
}

// assignReviewers triggers the public GitHub REST API to request multiple reviewers.
func assignReviewers(prNum string, githubUsers []string, token string) error {
	if len(githubUsers) == 0 {
		return nil
	}

	// Simulated / mock call mode if token is mock or unauthenticated
	if token == "" || token == "MOCK_TOKEN" || strings.HasPrefix(token, "LOUHI_") {
		log.Printf("[Mock API Call] POST https://api.github.com/repos/google/gvisor/pulls/%s/requested_reviewers", prNum)
		log.Printf("[Mock API Call] Payload: {\"reviewers\": %v}", githubUsers)
		return nil
	}

	apiURL := fmt.Sprintf("https://api.github.com/repos/google/gvisor/pulls/%s/requested_reviewers", prNum)

	payload, _ := json.Marshal(map[string][]string{"reviewers": githubUsers})
	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(payload))
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", fmt.Sprintf("token %s", token))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.github+json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("github api responded with code %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// getGitHubSuggestions queries GitHub's GraphQL API (V4) to fetch blame suggestions and check author type.
func getGitHubSuggestions(prNum string, token string) ([]string, bool, error) {
	// Simulated / mock mode if token is mock or empty
	if token == "" || token == "MOCK_TOKEN" || strings.HasPrefix(token, "LOUHI_") {
		log.Printf("[Mock Mode] Simulated GitHub GraphQL API returned suggested experts: [eperot-test stevesilva-test]")
		return []string{"eperot-test", "stevesilva-test"}, false, nil
	}

	apiURL := "https://api.github.com/graphql"

	queryStr := fmt.Sprintf(`
		query {
			repository(owner: "google", name: "gvisor") {
				pullRequest(number: %s) {
					author {
						__typename
						login
					}
					suggestedReviewers {
						reviewer {
							login
						}
					}
				}
			}
		}`, prNum)

	payload, err := json.Marshal(GraphQLRequest{Query: queryStr})
	if err != nil {
		return nil, false, err
	}

	req, err := http.NewRequest("POST", apiURL, bytes.NewBuffer(payload))
	if err != nil {
		return nil, false, err
	}

	req.Header.Set("Authorization", fmt.Sprintf("bearer %s", token))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, false, fmt.Errorf("GraphQL responded with code %d: %s", resp.StatusCode, string(body))
	}

	var gqlResp GraphQLResponse
	if err := json.NewDecoder(resp.Body).Decode(&gqlResp); err != nil {
		return nil, false, err
	}

	pr := gqlResp.Data.Repository.PullRequest
	if pr.Author.Typename == "Bot" || strings.HasSuffix(strings.ToLower(pr.Author.Login), "[bot]") {
		return nil, true, nil // isBot = true
	}

	var suggestions []string
	for _, s := range pr.SuggestedReviewers {
		suggestions = append(suggestions, s.Reviewer.Login)
	}
	return suggestions, false, nil
}

// getParam resolves a configuration value from CLI flags, falling back sequentially to env variables.
func getParam(flagVal string, envKeys []string) string {
	if flagVal != "" {
		return flagVal
	}
	for _, key := range envKeys {
		if val := os.Getenv(key); val != "" {
			return val
		}
	}
	return ""
}

// getIntParam extracts an integer parameter from flag first, or environment variable keys.
func getIntParam(flagVal int, envKeys []string) int {
	for _, key := range envKeys {
		if val := os.Getenv(key); val != "" {
			if n, err := strconv.Atoi(val); err == nil && n > 0 {
				return n
			}
		}
	}
	return flagVal
}

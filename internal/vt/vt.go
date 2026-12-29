// Package vt queries the VirusTotal API v3 for a file's known analysis
// results by SHA-256 hash. Used by the installer to flag sketchy install
// scripts before the user runs them.
//
// VT returns four relevant buckets in last_analysis_stats:
//   harmless    — engines that scanned and found nothing
//   malicious   — engines that flagged the file as malware
//   suspicious  — engines that flagged something fishy short of malware
//   undetected  — engines that scanned but had no signal
//
// A single malicious hit is noteworthy; several is a hard stop.
package vt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Stats struct {
	Harmless   int `json:"harmless"`
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Undetected int `json:"undetected"`
	Timeout    int `json:"timeout"`
}

type Verdict string

const (
	VerdictClean       Verdict = "clean"        // zero malicious, zero suspicious
	VerdictSuspicious  Verdict = "suspicious"   // suspicious > 0, malicious == 0
	VerdictMalicious   Verdict = "malicious"    // malicious > 0
	VerdictUnknown     Verdict = "unknown"      // hash not seen by VT
	VerdictUnavailable Verdict = "unavailable"  // API error / no key / rate-limited
)

type Result struct {
	Verdict   Verdict
	Stats     Stats
	LastSeen  time.Time
	Reason    string // human-readable context, esp. for Unknown / Unavailable
	Permalink string
}

// Check looks up sha256 in VT. If apiKey is empty it returns VerdictUnavailable
// without making a request.
func Check(ctx context.Context, apiKey, sha256 string) (*Result, error) {
	if apiKey == "" {
		return &Result{Verdict: VerdictUnavailable, Reason: "no API key set (FERRET_VT_API_KEY)"}, nil
	}
	if len(sha256) != 64 {
		return nil, fmt.Errorf("vt: invalid sha256 length %d", len(sha256))
	}
	url := "https://www.virustotal.com/api/v3/files/" + sha256
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return &Result{Verdict: VerdictUnavailable, Reason: err.Error()}, nil
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case 404:
		return &Result{Verdict: VerdictUnknown, Reason: "hash not known to VirusTotal"}, nil
	case 401, 403:
		return &Result{Verdict: VerdictUnavailable, Reason: fmt.Sprintf("VT auth error: %s", resp.Status)}, nil
	case 429:
		return &Result{Verdict: VerdictUnavailable, Reason: "VT rate-limited (free tier: 4 req/min, 500/day)"}, nil
	case 200:
		// fall through
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return &Result{Verdict: VerdictUnavailable, Reason: fmt.Sprintf("VT HTTP %s: %s", resp.Status, string(body))}, nil
	}

	var raw struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats Stats `json:"last_analysis_stats"`
				LastAnalysisDate  int64 `json:"last_analysis_date"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("vt: decode response: %w", err)
	}

	r := &Result{
		Stats:     raw.Data.Attributes.LastAnalysisStats,
		LastSeen:  time.Unix(raw.Data.Attributes.LastAnalysisDate, 0),
		Permalink: "https://www.virustotal.com/gui/file/" + sha256,
	}
	switch {
	case r.Stats.Malicious > 0:
		r.Verdict = VerdictMalicious
	case r.Stats.Suspicious > 0:
		r.Verdict = VerdictSuspicious
	default:
		r.Verdict = VerdictClean
	}
	return r, nil
}

// Format renders a one-paragraph summary for the user.
func (r *Result) Format() string {
	switch r.Verdict {
	case VerdictMalicious:
		return fmt.Sprintf("VirusTotal: MALICIOUS — %d engines flagged this file (suspicious: %d, harmless: %d)\n  %s",
			r.Stats.Malicious, r.Stats.Suspicious, r.Stats.Harmless, r.Permalink)
	case VerdictSuspicious:
		return fmt.Sprintf("VirusTotal: suspicious — %d engines raised flags short of malicious (harmless: %d)\n  %s",
			r.Stats.Suspicious, r.Stats.Harmless, r.Permalink)
	case VerdictClean:
		return fmt.Sprintf("VirusTotal: clean — 0 malicious, 0 suspicious across %d engines",
			r.Stats.Harmless+r.Stats.Undetected)
	case VerdictUnknown:
		return "VirusTotal: hash not seen before — VT has no record of this file"
	default:
		return fmt.Sprintf("VirusTotal: check skipped (%s)", r.Reason)
	}
}

// IsBlocker returns true when the result should force a user confirmation
// before proceeding.
func (r *Result) IsBlocker() bool {
	return r.Verdict == VerdictMalicious || r.Verdict == VerdictSuspicious
}

// ErrNoKey is used by callers that want to short-circuit on no-key.
var ErrNoKey = errors.New("vt: no API key")

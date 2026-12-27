// SPDX-License-Identifier: Apache-2.0

// Package remotemodule provides reusable Apache-2.0 helpers and middleware for
// customer-hosted backends implementing the remote.module.v1alpha1 contract.
package remotemodule

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// ContractVersion is the wire contract version implemented by this package.
	ContractVersion = "remote.module.v1alpha1"
	// MaxBodyBytes is the hard 64 KiB cap enforced on request and response bodies.
	MaxBodyBytes int64 = 64 << 10
	// MaxViewETagTTL bounds the lifetime of stateless HMAC viewEtags.
	MaxViewETagTTL = 15 * time.Minute
	// DefaultProxyMaxSkew is the default replay window for /ext/* HMAC assertions.
	DefaultProxyMaxSkew = 60 * time.Second
)

const (
	HeaderModuleID  = "X-Remote-Module-ID"
	HeaderSub       = "X-Remote-Module-Sub"
	HeaderEmail     = "X-Remote-Module-Email"
	HeaderGroups    = "X-Remote-Module-Groups"
	HeaderAuthTime  = "X-Remote-Module-Auth-Time"
	HeaderAMR       = "X-Remote-Module-AMR"
	HeaderChannel   = "X-Remote-Module-Channel"
	HeaderTimestamp = "X-Remote-Module-Timestamp"
	HeaderSignature = "X-Remote-Module-Signature"
)

var (
	// ModuleIDRe validates moduleId and screenId segments (no dots).
	ModuleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	// CoreIDRe validates open_core target IDs.
	CoreIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// JSONContentTypeRe matches application/json with optional charset=utf-8 only.
	JSONContentTypeRe = regexp.MustCompile(`(?i)^application/json(?:\s*;\s*charset=utf-8)?$`)
)

// Caller represents a verified human caller reaching a remote.module.v1alpha1 backend.
type Caller struct {
	Sub      string
	Email    string
	Groups   []string
	AuthTime time.Time
	AMR      []string
	Channel  string
}

// ClientInfo carries client compatibility metadata sent on every v1alpha1 POST.
type ClientInfo struct {
	RemoteVersion string   `json:"remoteVersion"`
	Platform      string   `json:"platform"`
	BlockTypes    []string `json:"blockTypes,omitempty"`
}

// ManifestRequest is the POST /v1alpha1/manifest request payload.
type ManifestRequest struct {
	Client ClientInfo `json:"client"`
}

// ManifestTab describes an optional module hub navigation tab.
type ManifestTab struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	ScreenID string `json:"screenId"`
}

// ManifestResponse is the POST /v1alpha1/manifest response payload.
type ManifestResponse struct {
	ModuleID           string       `json:"moduleId"`
	DisplayName        string       `json:"displayName"`
	Description        string       `json:"description,omitempty"`
	ContractVersion    string       `json:"contractVersion"`
	CellRegion         string       `json:"cellRegion"`
	OwnerTeam          string       `json:"ownerTeam"`
	SupportURL         string       `json:"supportUrl,omitempty"`
	SunsetAt           string       `json:"sunsetAt,omitempty"`
	MigrationMessage   string       `json:"migrationMessage,omitempty"`
	Tab                *ManifestTab `json:"tab,omitempty"`
	Slots              []string     `json:"slots,omitempty"`
	AllowedLinkOrigins []string     `json:"allowedLinkOrigins,omitempty"`
}

// SlotContext carries minimal residency-scoped context for POST /v1alpha1/slot.
type SlotContext struct {
	CellRegion string `json:"cellRegion"`
	RunID      string `json:"runId,omitempty"`
	MissionID  string `json:"missionId,omitempty"`
	RepoPath   string `json:"repoPath,omitempty"`
	Branch     string `json:"branch,omitempty"`
	State      string `json:"state,omitempty"`
}

// SlotRequest is the POST /v1alpha1/slot request payload.
type SlotRequest struct {
	Slot    string      `json:"slot"`
	Context SlotContext `json:"context"`
	Client  ClientInfo  `json:"client"`
}

// ScreenRequest is the POST /v1alpha1/screen request payload.
type ScreenRequest struct {
	ScreenID string            `json:"screenId"`
	Params   map[string]string `json:"params,omitempty"`
	Client   ClientInfo        `json:"client"`
}

// ActionRequest is the POST /v1alpha1/action request payload.
type ActionRequest struct {
	ActionID             string            `json:"actionId"`
	Params               map[string]string `json:"params,omitempty"`
	Inputs               map[string]string `json:"inputs,omitempty"`
	Reason               string            `json:"reason,omitempty"`
	ExpectedViewETag     string            `json:"expectedViewEtag"`
	DisplayedConfirmHash string            `json:"displayedConfirmHash"`
	IdempotencyKey       string            `json:"idempotencyKey"`
	CorrelationID        string            `json:"correlationId,omitempty"`
	SourceRunID          string            `json:"sourceRunId,omitempty"`
	SourceMissionID      string            `json:"sourceMissionId,omitempty"`
	Client               ClientInfo        `json:"client"`
}

// ActionResponse is the terminal 200 response from POST /v1alpha1/action.
type ActionResponse struct {
	StatusMessage string `json:"statusMessage"`
	Tone          string `json:"tone"`
	RefreshView   bool   `json:"refreshView"`
	NavigateTo    string `json:"navigateTo,omitempty"`
}

// ViewResponse is returned by POST /v1alpha1/slot and POST /v1alpha1/screen.
type ViewResponse struct {
	Title               string `json:"title"`
	Subtitle            string `json:"subtitle,omitempty"`
	GeneratedAt         string `json:"generatedAt"`
	RefreshAfterSeconds int    `json:"refreshAfterSeconds,omitempty"`
	ViewETag            string `json:"viewEtag,omitempty"`
	Blocks              []any  `json:"blocks"`
	Empty               bool   `json:"empty,omitempty"`
}

// ErrorBody is the canonical structured error envelope for all non-2xx responses.
type ErrorBody struct {
	Code             string            `json:"code"`
	Message          string            `json:"message"`
	FieldErrors      map[string]string `json:"fieldErrors,omitempty"`
	MinRemoteVersion string            `json:"minRemoteVersion,omitempty"`
}

// ActionDigestInput describes a mutate action whose confirmation hash is embedded inside viewEtag.
type ActionDigestInput struct {
	ActionID       string
	ConfirmTitle   string
	ConfirmSummary string
	Params         map[string]string
}

// StripBiDiAndControl removes ASCII C0/C1 controls and Unicode BiDi formatting characters.
func StripBiDiAndControl(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) ||
			r == 0x061c ||
			(r >= 0x200b && r <= 0x200f) ||
			(r >= 0x2028 && r <= 0x202e) ||
			(r >= 0x2060 && r <= 0x206f) ||
			r == 0xfeff {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ComputeDisplayedConfirmHash computes the exact cross-SDK canonical SHA-256 hex digest:
// sha256("v1alpha1\0" + actionId + "\0" + cleanTitle + "\0" + cleanSummary + "\0" + sortedKV(params))
// where sortedKV emits "k=v\0" sorted lexicographically by UTF-8 key bytes.
func ComputeDisplayedConfirmHash(actionID, confirmTitle, confirmSummary string, params map[string]string) string {
	cleanTitle := StripBiDiAndControl(confirmTitle)
	cleanSummary := StripBiDiAndControl(confirmSummary)

	h := sha256.New()
	_, _ = h.Write([]byte("v1alpha1\x00"))
	_, _ = h.Write([]byte(actionID))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(cleanTitle))
	_, _ = h.Write([]byte("\x00"))
	_, _ = h.Write([]byte(cleanSummary))
	_, _ = h.Write([]byte("\x00"))

	if len(params) > 0 {
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			_, _ = h.Write([]byte(k))
			_, _ = h.Write([]byte("="))
			_, _ = h.Write([]byte(params[k]))
			_, _ = h.Write([]byte("\x00"))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

type viewETagPayload struct {
	Sub            string            `json:"sub"`
	ModuleID       string            `json:"moduleId"`
	StateDigest    string            `json:"stateDigest"`
	Exp            int64             `json:"exp"`
	ConfirmDigests map[string]string `json:"confirmDigests"`
}

// MintViewETag creates a stateless HMAC-SHA256 viewEtag carrying per-action confirmation digests.
// Pass actionable state/policy version ONLY in stateDigest (never ticking telemetry).
func MintViewETag(secret []byte, caller Caller, moduleID, stateDigest string, actions []ActionDigestInput, now time.Time, ttl time.Duration) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("viewEtag HMAC secret is required")
	}
	if ttl <= 0 || ttl > MaxViewETagTTL {
		ttl = MaxViewETagTTL
	}
	digests := make(map[string]string, len(actions))
	for _, a := range actions {
		digests[a.ActionID] = ComputeDisplayedConfirmHash(a.ActionID, a.ConfirmTitle, a.ConfirmSummary, a.Params)
	}
	rawPayload, err := json.Marshal(viewETagPayload{
		Sub:            caller.Sub,
		ModuleID:       moduleID,
		StateDigest:    stateDigest,
		Exp:            now.UTC().Add(ttl).Unix(),
		ConfirmDigests: digests,
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(rawPayload)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(rawPayload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyViewAndConfirm verifies the HMAC viewEtag, caller binding, expiry, live stateDigest
// (returning VIEW_STALE on mismatch), and constant-time displayedConfirmHash (returning CONFIRM_MISMATCH).
func VerifyViewAndConfirm(secret []byte, caller Caller, moduleID, liveStateDigest string, req ActionRequest, now time.Time) (int, *ErrorBody) {
	if len(secret) == 0 {
		return http.StatusInternalServerError, &ErrorBody{Code: "INTERNAL", Message: "HMAC key not configured"}
	}
	payloadB64, sigB64, ok := strings.Cut(req.ExpectedViewETag, ".")
	if !ok || payloadB64 == "" || sigB64 == "" {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "Missing or malformed viewEtag; refresh state and re-confirm."}
	}
	rawPayload, err1 := base64.RawURLEncoding.DecodeString(payloadB64)
	gotSig, err2 := base64.RawURLEncoding.DecodeString(sigB64)
	if err1 != nil || err2 != nil {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "Invalid viewEtag encoding; refresh state and re-confirm."}
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(rawPayload)
	wantSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, wantSig) {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "Invalid viewEtag signature; refresh state and re-confirm."}
	}
	var p viewETagPayload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "Unreadable viewEtag payload; refresh state and re-confirm."}
	}
	if p.ModuleID != moduleID || p.Sub != caller.Sub {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "viewEtag does not match caller or module; refresh state."}
	}
	if now.UTC().Unix() > p.Exp {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "View expired; refresh state and re-confirm."}
	}
	if p.StateDigest != liveStateDigest {
		return http.StatusConflict, &ErrorBody{Code: "VIEW_STALE", Message: "State updated since this view loaded; review and re-confirm."}
	}
	expectedDigest, exists := p.ConfirmDigests[req.ActionID]
	if !exists || len(req.DisplayedConfirmHash) != len(expectedDigest) ||
		subtle.ConstantTimeCompare([]byte(strings.ToLower(req.DisplayedConfirmHash)), []byte(strings.ToLower(expectedDigest))) != 1 {
		return http.StatusConflict, &ErrorBody{Code: "CONFIRM_MISMATCH", Message: "Displayed confirmation summary did not match server digest."}
	}
	return 0, nil
}

// SignProxyAssertion computes the canonical length-prefixed HMAC-SHA256 signature
// for gateway /ext/<moduleId>/* identity assertions.
func SignProxyAssertion(secret string, moduleID, sub, email, groups, authTime, amr, channel, ts string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	for _, field := range []string{moduleID, sub, email, groups, authTime, amr, channel, ts} {
		_, _ = fmt.Fprintf(mac, "%d:%s\x00", len(field), field)
	}
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyProxyHMACAssertion validates HMAC-signed identity assertions injected by Converge's /ext/* proxy.
func VerifyProxyHMACAssertion(r *http.Request, expectedModuleID, secret string, maxSkew time.Duration, now time.Time) (Caller, error) {
	if r == nil || strings.TrimSpace(secret) == "" {
		return Caller{}, errors.New("proxy assertion secret not configured")
	}
	if maxSkew <= 0 {
		maxSkew = DefaultProxyMaxSkew
	}
	modID := strings.TrimSpace(r.Header.Get(HeaderModuleID))
	sub := strings.TrimSpace(r.Header.Get(HeaderSub))
	email := strings.TrimSpace(r.Header.Get(HeaderEmail))
	groupsRaw := strings.TrimSpace(r.Header.Get(HeaderGroups))
	authTimeRaw := strings.TrimSpace(r.Header.Get(HeaderAuthTime))
	amrRaw := strings.TrimSpace(r.Header.Get(HeaderAMR))
	channel := strings.TrimSpace(r.Header.Get(HeaderChannel))
	tsRaw := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
	sigRaw := strings.TrimSpace(r.Header.Get(HeaderSignature))

	if modID == "" || sub == "" || tsRaw == "" || sigRaw == "" {
		return Caller{}, errors.New("missing required proxy assertion headers")
	}
	if strings.TrimSpace(expectedModuleID) == "" {
		return Caller{}, errors.New("expected module id is required")
	}
	if modID != expectedModuleID {
		return Caller{}, fmt.Errorf("module id mismatch: got %q, want %q", modID, expectedModuleID)
	}
	tsUnix, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return Caller{}, errors.New("invalid proxy assertion timestamp")
	}
	delta := now.UTC().Sub(time.Unix(tsUnix, 0).UTC())
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return Caller{}, errors.New("proxy assertion expired")
	}
	want := SignProxyAssertion(secret, modID, sub, email, groupsRaw, authTimeRaw, amrRaw, channel, tsRaw)
	gotBytes, err1 := hex.DecodeString(strings.TrimPrefix(strings.ToLower(sigRaw), "sha256="))
	wantBytes, err2 := hex.DecodeString(strings.TrimPrefix(strings.ToLower(want), "sha256="))
	if err1 != nil || err2 != nil || !hmac.Equal(gotBytes, wantBytes) {
		return Caller{}, errors.New("proxy assertion signature mismatch")
	}

	var authTime time.Time
	if authTimeRaw != "" {
		if atUnix, parseErr := strconv.ParseInt(authTimeRaw, 10, 64); parseErr == nil && atUnix > 0 {
			authTime = time.Unix(atUnix, 0).UTC()
		}
	}
	return Caller{
		Sub:      sub,
		Email:    email,
		Groups:   splitNonEmptyCSV(groupsRaw),
		AuthTime: authTime,
		AMR:      splitNonEmptyCSV(amrRaw),
		Channel:  channel,
	}, nil
}

func splitNonEmptyCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

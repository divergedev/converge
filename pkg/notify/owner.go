package notify

import (
	"context"
	"errors"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/converge"
	"go.yaml.in/yaml/v3"
)

// OwnerRef describes the logical team, escalation leads, and optional sink key owning a repository.
type OwnerRef struct {
	Team    string   `json:"team,omitempty" yaml:"team,omitempty"`
	Leads   []string `json:"leads,omitempty" yaml:"leads,omitempty"`
	SinkKey string   `json:"sinkKey,omitempty" yaml:"sink_key,omitempty"`
}

// OwnerResolver resolves logical repository ownership for routing escalation notifications.
type OwnerResolver interface {
	Resolve(ctx context.Context, repoPath string, changedPaths []string) (OwnerRef, error)
}

// OwnerResolverFunc adapts a plain function into an OwnerResolver.
type OwnerResolverFunc func(ctx context.Context, repoPath string, changedPaths []string) (OwnerRef, error)

// Resolve implements OwnerResolver.
func (f OwnerResolverFunc) Resolve(ctx context.Context, repoPath string, changedPaths []string) (OwnerRef, error) {
	if f == nil {
		return OwnerRef{}, nil
	}
	return f(ctx, repoPath, changedPaths)
}

// ChainOwnerResolver tries Resolvers in order until one returns a non-empty Team or SinkKey,
// falling back to DefaultTeam if none match.
type ChainOwnerResolver struct {
	Resolvers   []OwnerResolver
	DefaultTeam string
}

// Resolve implements OwnerResolver.
func (c *ChainOwnerResolver) Resolve(ctx context.Context, repoPath string, changedPaths []string) (OwnerRef, error) {
	if c != nil {
		for _, r := range c.Resolvers {
			if r == nil {
				continue
			}
			ref, err := r.Resolve(ctx, repoPath, changedPaths)
			if err != nil {
				if ctx.Err() != nil {
					return OwnerRef{}, ctx.Err()
				}
				continue
			}
			ref.Team = strings.TrimSpace(ref.Team)
			ref.SinkKey = strings.TrimSpace(ref.SinkKey)
			if ref.Team != "" || ref.SinkKey != "" {
				return ref, nil
			}
		}
	}
	fallback := ""
	if c != nil {
		fallback = strings.TrimSpace(c.DefaultTeam)
	}
	return OwnerRef{Team: fallback}, nil
}

// StaticOwnerRule maps an exact repo path or glob pattern to an OwnerRef.
type StaticOwnerRule struct {
	Pattern string   `yaml:"pattern" json:"pattern"`
	Team    string   `yaml:"team" json:"team"`
	Leads   []string `yaml:"leads,omitempty" json:"leads,omitempty"`
	SinkKey string   `yaml:"sink_key,omitempty" json:"sinkKey,omitempty"`
}

// StaticOwnerResolver resolves ownership from an ordered list of exact/glob repo rules.
type StaticOwnerResolver struct {
	Rules []StaticOwnerRule
}

// Resolve implements OwnerResolver.
func (s *StaticOwnerResolver) Resolve(_ context.Context, repoPath string, _ []string) (OwnerRef, error) {
	if s == nil {
		return OwnerRef{}, nil
	}
	repo := strings.Trim(strings.TrimSpace(repoPath), "/")
	for _, rule := range s.Rules {
		pat := strings.Trim(strings.TrimSpace(rule.Pattern), "/")
		if pat == "" {
			continue
		}
		matched := pat == repo
		if !matched && strings.HasSuffix(pat, "/**") {
			prefix := strings.TrimSuffix(pat, "/**")
			matched = repo == prefix || strings.HasPrefix(repo, prefix+"/")
		}
		if !matched {
			if ok, err := path.Match(pat, repo); err == nil && ok {
				matched = true
			}
		}
		if matched {
			return OwnerRef{
				Team:    strings.TrimSpace(rule.Team),
				Leads:   trimNonEmpty(rule.Leads),
				SinkKey: strings.TrimSpace(rule.SinkKey),
			}, nil
		}
	}
	return OwnerRef{}, nil
}

type cachedOwner struct {
	ref     OwnerRef
	expires time.Time
}

// CatalogInfoOwnerResolver reads Backstage / service catalog-info.yaml via BlobReader
// and extracts spec.owner or spec.pod as Team with a TTL cache.
type CatalogInfoOwnerResolver struct {
	Reader converge.BlobReader
	Ref    string
	TTL    time.Duration
	Now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedOwner
}

// Resolve implements OwnerResolver.
func (r *CatalogInfoOwnerResolver) Resolve(ctx context.Context, repoPath string, _ []string) (OwnerRef, error) {
	if r == nil || r.Reader == nil {
		return OwnerRef{}, nil
	}
	repo := strings.Trim(strings.TrimSpace(repoPath), "/")
	if repo == "" {
		return OwnerRef{}, nil
	}
	now := time.Now().UTC()
	if r.Now != nil {
		now = r.Now().UTC()
	}
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	r.mu.Lock()
	if c, ok := r.cache[repo]; ok && now.Before(c.expires) {
		r.mu.Unlock()
		return c.ref, nil
	}
	r.mu.Unlock()

	refName := strings.TrimSpace(r.Ref)
	if refName == "" {
		refName = "HEAD"
	}
	raw, err := r.Reader.GetFileAtRef(ctx, repo, refName, "catalog-info.yaml")
	if err != nil {
		if errors.Is(err, converge.ErrBlobNotFound) {
			r.storeCache(repo, OwnerRef{}, now.Add(ttl))
			return OwnerRef{}, nil
		}
		return OwnerRef{}, err
	}
	var doc struct {
		Spec struct {
			Owner string `yaml:"owner"`
			Pod   string `yaml:"pod"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		r.storeCache(repo, OwnerRef{}, now.Add(ttl))
		return OwnerRef{}, nil
	}
	team := normalizeOwnerToken(doc.Spec.Owner)
	if team == "" {
		team = normalizeOwnerToken(doc.Spec.Pod)
	}
	out := OwnerRef{Team: team}
	r.storeCache(repo, out, now.Add(ttl))
	return out, nil
}

func (r *CatalogInfoOwnerResolver) storeCache(repo string, ref OwnerRef, expires time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cache == nil {
		r.cache = make(map[string]cachedOwner)
	}
	r.cache[repo] = cachedOwner{ref: ref, expires: expires}
}

// CodeownersOwnerResolver reads CODEOWNERS from a repo via BlobReader and resolves
// the first non-excluded owner matching changedPaths (or fallback "*").
type CodeownersOwnerResolver struct {
	Reader  converge.BlobReader
	Ref     string
	Exclude []string
	TTL     time.Duration
	Now     func() time.Time

	mu    sync.Mutex
	cache map[string]cachedCodeowners
}

type codeownerRule struct {
	pattern string
	owners  []string
}

type cachedCodeowners struct {
	rules   []codeownerRule
	expires time.Time
}

var codeownersCandidates = []string{"CODEOWNERS", ".gitlab/CODEOWNERS", ".github/CODEOWNERS"}

// Resolve implements OwnerResolver.
func (r *CodeownersOwnerResolver) Resolve(ctx context.Context, repoPath string, changedPaths []string) (OwnerRef, error) {
	if r == nil || r.Reader == nil {
		return OwnerRef{}, nil
	}
	repo := strings.Trim(strings.TrimSpace(repoPath), "/")
	if repo == "" {
		return OwnerRef{}, nil
	}
	rules, err := r.loadRules(ctx, repo)
	if err != nil {
		return OwnerRef{}, err
	}
	if len(rules) == 0 {
		return OwnerRef{}, nil
	}
	excluded := make(map[string]struct{}, len(r.Exclude))
	for _, ex := range r.Exclude {
		k := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ex), "@"))
		if k != "" {
			excluded[k] = struct{}{}
		}
	}
	// Try path-specific matches first (last matching rule wins, per CODEOWNERS semantics).
	if len(changedPaths) > 0 {
		for _, cp := range changedPaths {
			if owner := matchCodeowners(rules, strings.TrimSpace(cp), excluded); owner != "" {
				return OwnerRef{Team: owner}, nil
			}
		}
	}
	// Fallback to root wildcard rule.
	if owner := matchCodeowners(rules, "README.md", excluded); owner != "" {
		return OwnerRef{Team: owner}, nil
	}
	return OwnerRef{}, nil
}

func (r *CodeownersOwnerResolver) loadRules(ctx context.Context, repo string) ([]codeownerRule, error) {
	now := time.Now().UTC()
	if r.Now != nil {
		now = r.Now().UTC()
	}
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	r.mu.Lock()
	if c, ok := r.cache[repo]; ok && now.Before(c.expires) {
		r.mu.Unlock()
		return c.rules, nil
	}
	r.mu.Unlock()

	refName := strings.TrimSpace(r.Ref)
	if refName == "" {
		refName = "HEAD"
	}
	for _, candidate := range codeownersCandidates {
		raw, err := r.Reader.GetFileAtRef(ctx, repo, refName, candidate)
		if err != nil {
			if errors.Is(err, converge.ErrBlobNotFound) {
				continue
			}
			return nil, err
		}
		rules := parseCodeowners(string(raw))
		r.mu.Lock()
		if r.cache == nil {
			r.cache = make(map[string]cachedCodeowners)
		}
		r.cache[repo] = cachedCodeowners{rules: rules, expires: now.Add(ttl)}
		r.mu.Unlock()
		return rules, nil
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = make(map[string]cachedCodeowners)
	}
	r.cache[repo] = cachedCodeowners{rules: nil, expires: now.Add(ttl)}
	r.mu.Unlock()
	return nil, nil
}

func parseCodeowners(content string) []codeownerRule {
	var rules []codeownerRule
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pat := fields[0]
		var owners []string
		for _, tok := range fields[1:] {
			if strings.HasPrefix(tok, "@") {
				owners = append(owners, tok)
			}
		}
		if len(owners) > 0 {
			rules = append(rules, codeownerRule{pattern: pat, owners: owners})
		}
	}
	return rules
}

func matchCodeowners(rules []codeownerRule, filePath string, excluded map[string]struct{}) string {
	fp := strings.TrimPrefix(strings.TrimSpace(filePath), "/")
	if fp == "" {
		return ""
	}
	var matchedOwners []string
	for _, rule := range rules {
		if codeownerPatternMatches(rule.pattern, fp) {
			matchedOwners = rule.owners
		}
	}
	for _, owner := range matchedOwners {
		raw := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(owner), "@"))
		if _, skip := excluded[raw]; skip {
			continue
		}
		// Also check final path segment (e.g. "dependency-mergers" vs "@org/team/dependency-mergers").
		if idx := strings.LastIndex(raw, "/"); idx >= 0 {
			if _, skip := excluded[raw[idx+1:]]; skip {
				continue
			}
		}
		return normalizeOwnerToken(owner)
	}
	return ""
}

func codeownerPatternMatches(pattern, filePath string) bool {
	p := strings.TrimSpace(pattern)
	if p == "*" || p == "/*" || p == "**" {
		return true
	}
	p = strings.TrimPrefix(p, "/")
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(filePath, p)
	}
	if ok, err := path.Match(p, filePath); err == nil && ok {
		return true
	}
	if !strings.Contains(p, "/") {
		if ok, err := path.Match(p, path.Base(filePath)); err == nil && ok {
			return true
		}
	}
	return strings.HasPrefix(filePath, p+"/")
}

func normalizeOwnerToken(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "@")
	if idx := strings.Index(s, ":"); idx >= 0 {
		// e.g. "group:default/platform" -> "default/platform"
		s = s[idx+1:]
	}
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func trimNonEmpty(items []string) []string {
	var out []string
	for _, item := range items {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

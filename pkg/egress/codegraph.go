package egress

import (
	"encoding/json"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/divergedev/converge/pkg/converge"
)

const (
	// DefaultCodeGraphRateLimitPerMin is the default per-task request quota for GET /context/graph.
	DefaultCodeGraphRateLimitPerMin = 30
	codeGraphQueryPath              = "/context/graph"
)

// CodeGraphHandlerConfig configures the read-only HMAC-authenticated code graph egress endpoint.
type CodeGraphHandlerConfig struct {
	SigningKey      string
	RateLimitPerMin int
	RepoFilter      func(repo string) bool
	Now             func() time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type taskRateLimiter struct {
	mu       sync.Mutex
	rpm      float64
	capacity float64
	buckets  map[string]*tokenBucket
}

func newTaskRateLimiter(rpm int) *taskRateLimiter {
	if rpm <= 0 {
		rpm = DefaultCodeGraphRateLimitPerMin
	}
	return &taskRateLimiter{
		rpm:      float64(rpm),
		capacity: float64(rpm),
		buckets:  make(map[string]*tokenBucket),
	}
}

func (l *taskRateLimiter) allow(taskID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[taskID]
	if !ok {
		l.buckets[taskID] = &tokenBucket{
			tokens: l.capacity - 1,
			last:   now,
		}
		return true
	}

	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * (l.rpm / 60.0)
		if b.tokens > l.capacity {
			b.tokens = l.capacity
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// NewCodeGraphHandler constructs a read-only GET /context/graph handler protected by
// stateless HMAC bearer verification, per-task token-bucket rate limiting, query clamping,
// and optional repository filtering.
func NewCodeGraphHandler(graph converge.CodeGraph, cfg CodeGraphHandlerConfig) http.Handler {
	signingKey := strings.TrimSpace(cfg.SigningKey)
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	limiter := newTaskRateLimiter(cfg.RateLimitPerMin)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasDotDotSegment(r.URL.Path) || hasDotDotSegment(r.URL.EscapedPath()) {
			http.Error(w, ErrDisallowedPath.Error(), http.StatusForbidden)
			return
		}
		if path.Clean("/"+strings.TrimPrefix(r.URL.Path, "/")) != codeGraphQueryPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if graph == nil || signingKey == "" {
			http.Error(w, "code graph endpoint not configured", http.StatusServiceUnavailable)
			return
		}

		tok, ok := extractBearerNonce(r.Header.Get("Authorization"))
		if !ok {
			http.Error(w, "missing sandbox egress bearer token", http.StatusUnauthorized)
			return
		}
		now := nowFn().UTC()
		taskID, valid := VerifySignedNonce(signingKey, tok, now)
		if !valid {
			http.Error(w, "invalid or expired sandbox egress token", http.StatusUnauthorized)
			return
		}

		if !limiter.allow(taskID, now) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		q, err := parseCodeGraphQuery(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q = q.Clamp()

		if cfg.RepoFilter != nil && q.Repo != "" && !cfg.RepoFilter(q.Repo) {
			http.Error(w, "repository denied by egress filter", http.StatusForbidden)
			return
		}

		res, err := graph.Query(r.Context(), q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if cfg.RepoFilter != nil {
			res = filterGraphResultByRepo(res, cfg.RepoFilter)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(res)
	})
}

func parseCodeGraphQuery(r *http.Request) (converge.GraphQuery, error) {
	vals := r.URL.Query()
	q := converge.GraphQuery{
		Kind:     converge.GraphQueryKind(vals.Get("kind")),
		Repo:     vals.Get("repo"),
		EntityID: vals.Get("entity_id"),
		TargetID: vals.Get("target_id"),
		Query:    vals.Get("q"),
	}
	for _, raw := range vals["relation_kinds"] {
		for _, part := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				q.RelationKinds = append(q.RelationKinds, trimmed)
			}
		}
	}
	if raw := strings.TrimSpace(vals.Get("max_hops")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return converge.GraphQuery{}, &badQueryError{msg: "invalid max_hops"}
		}
		q.MaxHops = n
	}
	if raw := strings.TrimSpace(vals.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return converge.GraphQuery{}, &badQueryError{msg: "invalid limit"}
		}
		q.Limit = n
	}
	if raw := strings.TrimSpace(vals.Get("max_bytes")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return converge.GraphQuery{}, &badQueryError{msg: "invalid max_bytes"}
		}
		q.MaxBytes = n
	}
	return q, nil
}

type badQueryError struct {
	msg string
}

func (e *badQueryError) Error() string { return e.msg }

func filterGraphResultByRepo(res converge.GraphQueryResult, allow func(repo string) bool) converge.GraphQueryResult {
	deniedEntities := make(map[string]bool)
	filteredEntities := make([]converge.GraphEntity, 0, len(res.Entities))
	for _, e := range res.Entities {
		if e.Repo != "" && !allow(e.Repo) {
			deniedEntities[e.ID] = true
			continue
		}
		filteredEntities = append(filteredEntities, e)
	}
	if len(res.Entities) > 0 {
		res.Entities = filteredEntities
	}

	if len(res.Relations) > 0 && len(deniedEntities) > 0 {
		filteredRels := make([]converge.GraphRelation, 0, len(res.Relations))
		for _, rel := range res.Relations {
			if deniedEntities[rel.From] || deniedEntities[rel.To] {
				continue
			}
			filteredRels = append(filteredRels, rel)
		}
		res.Relations = filteredRels
	}

	if len(res.ImpactedRepos) > 0 {
		filteredRepos := make([]string, 0, len(res.ImpactedRepos))
		for _, repo := range res.ImpactedRepos {
			if allow(repo) {
				filteredRepos = append(filteredRepos, repo)
			}
		}
		res.ImpactedRepos = filteredRepos
	}
	return res
}

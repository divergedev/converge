package driver

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/divergedev/converge/pkg/converge"
)

// StrictDriver extends converge.BuilderDriver with explicit validation errors so callers
// fail closed when required fields (such as explicit model pinning) are missing.
type StrictDriver interface {
	converge.BuilderDriver
	BuildArgs(model string, prompt string) ([]string, error)
}

// AgyDriver builds non-interactive Antigravity CLI invocations pinned to an explicit model.
type AgyDriver struct {
	Binary   string
	Provider string
}

// Name returns the driver identifier.
func (d AgyDriver) Name() string { return "agy" }

// BuildArgs validates inputs and constructs an agy CLI argument list.
func (d AgyDriver) BuildArgs(model string, prompt string) ([]string, error) {
	m := strings.TrimSpace(model)
	if m == "" {
		return nil, errors.New("agy driver requires an explicit model (refusing implicit default)")
	}
	if strings.TrimSpace(prompt) == "" {
		return nil, errors.New("agy driver requires a non-empty prompt")
	}
	bin := d.Binary
	if bin == "" {
		bin = "agy"
	}
	provider := d.Provider
	if provider == "" {
		provider = "gemini"
	}
	settingsJSON := fmt.Sprintf(`{"modelProvider":%q}`, provider)
	return []string{
		bin,
		"--settings", settingsJSON,
		"--model", m,
		"--output-format", "stream-json",
		"--dangerously-skip-permissions",
		"--disable-slash-commands",
		"-p=" + prompt,
	}, nil
}

// BuildInvocation implements converge.BuilderDriver; returns nil if validation fails.
func (d AgyDriver) BuildInvocation(model string, prompt string) []string {
	args, err := d.BuildArgs(model, prompt)
	if err != nil {
		return nil
	}
	return args
}

// OpenCodeDriver builds non-interactive OpenCode CLI invocations.
type OpenCodeDriver struct {
	Binary string
}

// Name returns the driver identifier.
func (d OpenCodeDriver) Name() string { return "opencode" }

// BuildArgs validates inputs and constructs an opencode CLI argument list.
func (d OpenCodeDriver) BuildArgs(model string, prompt string) ([]string, error) {
	m := strings.TrimSpace(model)
	if m == "" {
		return nil, errors.New("opencode driver requires an explicit model")
	}
	if strings.TrimSpace(prompt) == "" {
		return nil, errors.New("opencode driver requires a non-empty prompt")
	}
	bin := d.Binary
	if bin == "" {
		bin = "opencode"
	}
	return []string{
		bin,
		"run",
		"--model", m,
		"--format", "json",
		prompt,
	}, nil
}

// BuildInvocation implements converge.BuilderDriver; returns nil if validation fails.
func (d OpenCodeDriver) BuildInvocation(model string, prompt string) []string {
	args, err := d.BuildArgs(model, prompt)
	if err != nil {
		return nil
	}
	return args
}

// ClaudeDriver builds non-interactive Claude CLI invocations.
type ClaudeDriver struct {
	Binary string
}

// Name returns the driver identifier.
func (d ClaudeDriver) Name() string { return "claude" }

// BuildArgs validates inputs and constructs a claude CLI argument list.
func (d ClaudeDriver) BuildArgs(model string, prompt string) ([]string, error) {
	m := strings.TrimSpace(model)
	if m == "" {
		return nil, errors.New("claude driver requires an explicit model")
	}
	if strings.TrimSpace(prompt) == "" {
		return nil, errors.New("claude driver requires a non-empty prompt")
	}
	bin := d.Binary
	if bin == "" {
		bin = "claude"
	}
	return []string{
		bin,
		"-p",
		"--verbose",
		"--model", m,
		"--output-format", "stream-json",
		"--dangerously-skip-permissions",
		prompt,
	}, nil
}

// BuildInvocation implements converge.BuilderDriver; returns nil if validation fails.
func (d ClaudeDriver) BuildInvocation(model string, prompt string) []string {
	args, err := d.BuildArgs(model, prompt)
	if err != nil {
		return nil
	}
	return args
}

// Registry maps driver names to BuilderDriver implementations.
type Registry struct {
	drivers map[string]converge.BuilderDriver
}

// NewRegistry returns a Registry populated with the built-in drivers plus any overrides.
func NewRegistry(drivers ...converge.BuilderDriver) *Registry {
	r := &Registry{drivers: make(map[string]converge.BuilderDriver)}
	for _, d := range drivers {
		r.Register(d)
	}
	return r
}

// DefaultRegistry creates a Registry preloaded with AgyDriver, OpenCodeDriver, and ClaudeDriver.
func DefaultRegistry() *Registry {
	return NewRegistry(AgyDriver{}, OpenCodeDriver{}, ClaudeDriver{})
}

// Register adds or replaces a BuilderDriver keyed by its Name().
func (r *Registry) Register(d converge.BuilderDriver) {
	if r == nil || d == nil {
		return
	}
	r.drivers[d.Name()] = d
}

// Get looks up a driver by name.
func (r *Registry) Get(name string) (converge.BuilderDriver, bool) {
	if r == nil {
		return nil, false
	}
	d, ok := r.drivers[name]
	return d, ok
}

// Names returns sorted registered driver names.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.drivers))
	for k := range r.drivers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// UsageSummary aggregates token and prompt-cache telemetry parsed from builder stream-json output.
type UsageSummary struct {
	Turns           int   `json:"turns"`
	InputTokens     int64 `json:"inputTokens"`
	OutputTokens    int64 `json:"outputTokens"`
	ThinkingTokens  int64 `json:"thinkingTokens"`
	CacheReadTokens int64 `json:"cacheReadTokens"`
	TotalTokens     int64 `json:"totalTokens"`
}

// CacheReadRatio returns CacheReadTokens / InputTokens (or 0 when InputTokens is zero),
// measuring prompt cache hit efficiency for agy/gemini telemetry where input_tokens includes cached reads.
func (u UsageSummary) CacheReadRatio() float64 {
	if u.InputTokens <= 0 {
		return 0
	}
	ratio := float64(u.CacheReadTokens) / float64(u.InputTokens)
	if ratio > 1.0 {
		return 1.0
	}
	return ratio
}

type streamUsagePayload struct {
	InputTokens     int64 `json:"input_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	ThinkingTokens  int64 `json:"thinking_tokens"`
	CacheReadTokens int64 `json:"cache_read_tokens"`
	TotalTokens     int64 `json:"total_tokens"`
}

type streamJSONEnvelope struct {
	Type   string              `json:"type"`
	Usage  *streamUsagePayload `json:"usage"`
	Result json.RawMessage     `json:"result"`
}

// ParseStreamJSONUsage scans stream-json NDJSON lines and aggregates all emitted usage blocks.
func ParseStreamJSONUsage(r io.Reader) (UsageSummary, error) {
	var sum UsageSummary
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var env streamJSONEnvelope
		if err := json.Unmarshal(line, &env); err != nil {
			continue
		}
		u := env.Usage
		if u == nil {
			rawRes := bytes.TrimSpace(env.Result)
			if bytes.HasPrefix(rawRes, []byte("{")) {
				var nested struct {
					Usage *streamUsagePayload `json:"usage"`
				}
				if err := json.Unmarshal(rawRes, &nested); err == nil {
					u = nested.Usage
				}
			}
		}
		if u == nil {
			continue
		}
		sum.Turns++
		sum.InputTokens += u.InputTokens
		sum.OutputTokens += u.OutputTokens
		sum.ThinkingTokens += u.ThinkingTokens
		sum.CacheReadTokens += u.CacheReadTokens
		sum.TotalTokens += u.TotalTokens
	}
	if err := scanner.Err(); err != nil {
		return sum, fmt.Errorf("scan stream-json: %w", err)
	}
	return sum, nil
}

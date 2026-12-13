package driver

import (
	"math"
	"slices"
	"strings"
	"testing"
)

func TestAgyDriver_BuildArgsAndFailClosed(t *testing.T) {
	d := AgyDriver{}
	if _, err := d.BuildArgs("", "fix bug"); err == nil {
		t.Fatal("expected error when model is empty")
	}
	if _, err := d.BuildArgs("gemini-2.5-flash", "   "); err == nil {
		t.Fatal("expected error when prompt is empty")
	}
	if got := d.BuildInvocation("", "fix bug"); got != nil {
		t.Fatalf("expected nil invocation when model missing, got %v", got)
	}

	args, err := d.BuildArgs("gemini-2.5-flash", "update module")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{
		"agy",
		"--settings", `{"modelProvider":"gemini"}`,
		"--model", "gemini-2.5-flash",
		"--output-format", "stream-json",
		"--dangerously-skip-permissions",
		"--disable-slash-commands",
		"-p=update module",
	}
	if !slices.Equal(args, want) {
		t.Fatalf("got args %v, want %v", args, want)
	}

	dashArgs, err := d.BuildArgs("gemini-2.5-flash", "-fix --leading-dash prompt")
	if err != nil {
		t.Fatalf("unexpected error for leading-dash prompt: %v", err)
	}
	wantDash := []string{
		"agy",
		"--settings", `{"modelProvider":"gemini"}`,
		"--model", "gemini-2.5-flash",
		"--output-format", "stream-json",
		"--dangerously-skip-permissions",
		"--disable-slash-commands",
		"-p=-fix --leading-dash prompt",
	}
	if !slices.Equal(dashArgs, wantDash) {
		t.Fatalf("got dashArgs %v, want %v", dashArgs, wantDash)
	}
}

func TestDefaultRegistry_Drivers(t *testing.T) {
	reg := DefaultRegistry()
	wantNames := []string{"agy", "claude", "opencode"}
	if got := reg.Names(); !slices.Equal(got, wantNames) {
		t.Fatalf("got driver names %v, want %v", got, wantNames)
	}

	oc, ok := reg.Get("opencode")
	if !ok {
		t.Fatal("expected opencode driver")
	}
	if args := oc.BuildInvocation("model-x", "do work"); len(args) == 0 || args[0] != "opencode" {
		t.Fatalf("unexpected opencode args: %v", args)
	}

	cl, ok := reg.Get("claude")
	if !ok {
		t.Fatal("expected claude driver")
	}
	args := cl.BuildInvocation("claude-sonnet", "do work")
	wantClaude := []string{"claude", "-p", "--verbose", "--model", "claude-sonnet", "--output-format", "stream-json", "--dangerously-skip-permissions", "do work"}
	if !slices.Equal(args, wantClaude) {
		t.Fatalf("unexpected claude args: %v, want %v", args, wantClaude)
	}
}

func TestParseStreamJSONUsage_CacheTelemetry(t *testing.T) {
	stream := strings.Join([]string{
		`not json log noise`,
		`{"type":"turn","usage":{"input_tokens":1000,"output_tokens":120,"thinking_tokens":40,"cache_read_tokens":0,"total_tokens":1160}}`,
		`{"type":"result","result":{"usage":{"input_tokens":1000,"output_tokens":80,"thinking_tokens":10,"cache_read_tokens":800,"total_tokens":1090}}}`,
	}, "\n")

	sum, err := ParseStreamJSONUsage(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Turns != 2 {
		t.Fatalf("turns=%d, want 2", sum.Turns)
	}
	if sum.InputTokens != 2000 || sum.OutputTokens != 200 || sum.ThinkingTokens != 50 || sum.CacheReadTokens != 800 || sum.TotalTokens != 2250 {
		t.Fatalf("unexpected usage summary: %+v", sum)
	}
	wantRatio := 0.4
	if math.Abs(sum.CacheReadRatio()-wantRatio) > 1e-9 {
		t.Fatalf("CacheReadRatio=%.4f, want %.4f", sum.CacheReadRatio(), wantRatio)
	}

	var empty UsageSummary
	if empty.CacheReadRatio() != 0 {
		t.Fatalf("expected 0 ratio for empty summary, got %v", empty.CacheReadRatio())
	}
}

func TestParseStreamJSONUsage_StringResult(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"assistant","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}`,
		`{"type":"result","result":"done","usage":{"input_tokens":500,"output_tokens":50,"total_tokens":550}}`,
	}, "\n")

	sum, err := ParseStreamJSONUsage(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sum.Turns != 2 || sum.InputTokens != 600 || sum.OutputTokens != 70 || sum.TotalTokens != 670 {
		t.Fatalf("unexpected usage summary for string result: %+v", sum)
	}
}

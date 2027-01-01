package holdout

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"github.com/divergedev/converge/pkg/dlp"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestValidateJSONPath_AndExtractJSONScalar(t *testing.T) {
	valid := []string{"$", "$.id", "$.data.items[0].order_id", "$[12].name-part"}
	for _, expr := range valid {
		if expr == "$" {
			if err := ValidateJSONPath(expr); err == nil {
				t.Fatalf("expected bare '$' rejected")
			}
			continue
		}
		if err := ValidateJSONPath(expr); err != nil {
			t.Fatalf("expected valid json_path %q, got %v", expr, err)
		}
	}
	invalid := []string{"", "$.*", "$..id", "$[?(@.a==1)]", "$[0:2]", "id", "$.a[12345]"}
	for _, expr := range invalid {
		if err := ValidateJSONPath(expr); !errors.Is(err, ErrJSONPathInvalid) {
			t.Fatalf("expected ErrJSONPathInvalid for %q, got %v", expr, err)
		}
	}

	raw := []byte(`{"id":"ord-42","count":9007199254740993,"ok":true,"arr":["x","y"],"obj":{"a":1},"nilVal":null}`)
	if got, err := ExtractJSONScalar(raw, "$.id"); err != nil || got != "ord-42" {
		t.Fatalf("$.id = %q, %v", got, err)
	}
	if got, err := ExtractJSONScalar(raw, "$.count"); err != nil || got != "9007199254740993" {
		t.Fatalf("$.count = %q, %v", got, err)
	}
	if got, err := ExtractJSONScalar(raw, "$.ok"); err != nil || got != "true" {
		t.Fatalf("$.ok = %q, %v", got, err)
	}
	if got, err := ExtractJSONScalar(raw, "$.arr[1]"); err != nil || got != "y" {
		t.Fatalf("$.arr[1] = %q, %v", got, err)
	}
	for _, expr := range []string{"$.obj", "$.arr", "$.nilVal", "$.missing", "$.arr[9]"} {
		if _, err := ExtractJSONScalar(raw, expr); !errors.Is(err, ErrJSONPathNotFound) {
			t.Fatalf("expected ErrJSONPathNotFound for %q, got %v", expr, err)
		}
	}
}

func TestHoldoutBundleV2_ValidationNormalizationAndMultiStepExecution(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(d []byte) ([]byte, error) { return ecdsa.SignASN1(rand.Reader, priv, d) }

	bundle := &convergev1.HoldoutBundle{
		SchemaVersion: BundleSchemaVersionV2,
		Suite:         "orders-v2",
		Semver:        "2.0.0",
		TargetMode:    convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW,
		Scenarios: []*convergev1.HoldoutScenario{{
			Id:          "create-wait-fetch",
			RepoPattern: "acme/*",
			Steps: []*convergev1.HoldoutStep{
				{
					Id: "create-order",
					Kind: &convergev1.HoldoutStep_Http{Http: &convergev1.HttpStep{
						Method: convergev1.HttpMethod_HTTP_METHOD_POST,
						Path:   "/orders",
						Headers: []*convergev1.HoldoutHeader{
							{Name: "X-Trace", Value: "1"},
							{Name: "Content-Type", Value: "application/json"},
						},
						Body: []byte(`{"item":"widget"}`),
						Assertions: []*convergev1.HoldoutAssertion{
							{Kind: &convergev1.HoldoutAssertion_ExpectStatus{ExpectStatus: 201}},
						},
						Extractions: []*convergev1.VariableExtraction{
							{
								VarName: "loc_id",
								Source: &convergev1.VariableExtraction_Header{Header: &convergev1.HeaderExtraction{
									HeaderName:      "location",
									LastPathSegment: true,
								}},
							},
							{
								VarName: "order_id",
								Source:  &convergev1.VariableExtraction_JsonPath{JsonPath: "$.order.id"},
							},
						},
					}},
				},
				{
					Id: "wait-ready",
					Kind: &convergev1.HoldoutStep_WaitCondition{WaitCondition: &convergev1.WaitConditionStep{
						Interval: durationpb.New(time.Second),
						Timeout:  durationpb.New(5 * time.Second),
						Poll: &convergev1.HttpStep{
							Method: convergev1.HttpMethod_HTTP_METHOD_GET,
							Path:   "/orders/{{order_id}}/status?ref={{loc_id}}",
							Assertions: []*convergev1.HoldoutAssertion{
								{Kind: &convergev1.HoldoutAssertion_ExpectStatus{ExpectStatus: 200}},
								{Kind: &convergev1.HoldoutAssertion_RequireSubstring{RequireSubstring: "READY"}},
							},
						},
					}},
				},
			},
		}},
	}

	raw, sha, err := BuildSignedEnvelope(bundle, "kms-key-1", sign)
	if err != nil {
		t.Fatalf("BuildSignedEnvelope v2: %v", err)
	}
	decoded, env, err := VerifyAndDecodeEnvelope(raw, sha, &priv.PublicKey, DefaultMaxScenarios)
	if err != nil {
		t.Fatalf("VerifyAndDecodeEnvelope v2: %v", err)
	}
	if env.GetSchemaVersion() != EnvelopeSchemaVersion {
		t.Fatalf("expected envelope schema_version=1, got %d", env.GetSchemaVersion())
	}
	// Verify recursive header sorting on steps[].http.headers and extraction sorting.
	h0 := decoded.GetScenarios()[0].GetSteps()[0].GetHttp().GetHeaders()[0].GetName()
	if h0 != "Content-Type" {
		t.Fatalf("expected sorted first step header Content-Type, got %q", h0)
	}
	e0 := decoded.GetScenarios()[0].GetSteps()[0].GetHttp().GetExtractions()[0].GetVarName()
	if e0 != "loc_id" {
		t.Fatalf("expected sorted first extraction loc_id, got %q", e0)
	}

	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/orders":
			w.Header().Set("Location", "https://previews.example.com/orders/ord-99")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"order":{"id":"ord-99"}}`))
		case "/orders/ord-99/status":
			if r.URL.Query().Get("ref") != "ord-99" {
				http.Error(w, "missing ref", http.StatusBadRequest)
				return
			}
			if polls.Add(1) < 2 {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`PENDING`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`READY`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	scenarios, err := BundleToScenarios(decoded)
	if err != nil {
		t.Fatalf("BundleToScenarios: %v", err)
	}
	// Override wait interval to run quickly in unit test.
	scenarios[0].Steps[1].WaitCondition.Interval = 10 * time.Millisecond

	var progress []string
	runner := &Runner{
		Scenarios:  scenarios,
		OnProgress: func(d string) { progress = append(progress, d) },
	}
	res, err := runner.Verify(context.Background(), srv.URL, "acme/svc")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !res.Passed || res.Executed != 1 || res.Failed != 0 {
		t.Fatalf("expected multi-step pass, got %+v", res)
	}
	if len(progress) < 4 {
		t.Fatalf("expected OnProgress callbacks for scenario, steps, and polls, got %v", progress)
	}
}

func TestHoldoutV2_RejectsTraversalPIIAndBannedNestedHeaders(t *testing.T) {
	// Reject banned header in nested step and location without last_path_segment.
	banned := &convergev1.HoldoutBundle{
		SchemaVersion: BundleSchemaVersionV2,
		Suite:         "bad",
		Semver:        "2.0.0",
		TargetMode:    convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW,
		Scenarios: []*convergev1.HoldoutScenario{{
			Id: "bad-nested-hdr",
			Steps: []*convergev1.HoldoutStep{{
				Id: "s1",
				Kind: &convergev1.HoldoutStep_Http{Http: &convergev1.HttpStep{
					Method:  convergev1.HttpMethod_HTTP_METHOD_GET,
					Path:    "/a",
					Headers: []*convergev1.HoldoutHeader{{Name: "Authorization", Value: "Bearer x"}},
				}},
			}},
		}},
	}
	if err := ValidateBundle(banned, DefaultMaxScenarios); !errors.Is(err, ErrHeaderBanned) {
		t.Fatalf("expected ErrHeaderBanned for nested header, got %v", err)
	}

	locNoSeg := &convergev1.HoldoutBundle{
		SchemaVersion: BundleSchemaVersionV2,
		Suite:         "bad",
		Semver:        "2.0.0",
		TargetMode:    convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW,
		Scenarios: []*convergev1.HoldoutScenario{{
			Id: "bad-loc",
			Steps: []*convergev1.HoldoutStep{{
				Id: "s1",
				Kind: &convergev1.HoldoutStep_Http{Http: &convergev1.HttpStep{
					Method: convergev1.HttpMethod_HTTP_METHOD_GET,
					Path:   "/a",
					Extractions: []*convergev1.VariableExtraction{{
						VarName: "loc",
						Source: &convergev1.VariableExtraction_Header{Header: &convergev1.HeaderExtraction{
							HeaderName:      "location",
							LastPathSegment: false,
						}},
					}},
				}},
			}},
		}},
	}
	if err := ValidateBundle(locNoSeg, DefaultMaxScenarios); !errors.Is(err, ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid for location without last_path_segment, got %v", err)
	}

	// XOR enforcement: legacy + steps rejected.
	xorBad := &convergev1.HoldoutBundle{
		SchemaVersion: BundleSchemaVersionV2,
		Suite:         "bad",
		Semver:        "2.0.0",
		TargetMode:    convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW,
		Scenarios: []*convergev1.HoldoutScenario{{
			Id:     "xor-bad",
			Method: convergev1.HttpMethod_HTTP_METHOD_GET,
			Path:   "/a",
			Steps: []*convergev1.HoldoutStep{{
				Id:   "s1",
				Kind: &convergev1.HoldoutStep_Http{Http: &convergev1.HttpStep{Method: convergev1.HttpMethod_HTTP_METHOD_GET, Path: "/b"}},
			}},
		}},
	}
	if err := ValidateBundle(xorBad, DefaultMaxScenarios); !errors.Is(err, ErrBundleInvalid) {
		t.Fatalf("expected ErrBundleInvalid for XOR violation, got %v", err)
	}

	// Variable taint tests: ".." and DLP-blocked values must fail with step=1 and proper categories.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dotdot":
			_, _ = w.Write([]byte(`{"id":"../../admin"}`))
		case "/pii":
			_, _ = w.Write([]byte(`{"id":"SENSITIVE-12345"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	runner := &Runner{
		Scenarios: []Scenario{
			{
				ID: "dotdot-sc",
				Steps: []Step{{
					ID: "s1",
					HTTP: &HTTPStep{
						Method:      http.MethodGet,
						Path:        "/dotdot",
						Extractions: []VariableExtraction{{VarName: "x", JSONPath: "$.id"}},
					},
				}},
			},
			{
				ID: "pii-sc",
				Steps: []Step{{
					ID: "s1",
					HTTP: &HTTPStep{
						Method:      http.MethodGet,
						Path:        "/pii",
						Extractions: []VariableExtraction{{VarName: "x", JSONPath: "$.id"}},
					},
				}},
			},
		},
		DLPInspector: dlp.InspectorFunc(func(_ context.Context, text string) ([]string, error) {
			if strings.Contains(text, "SENSITIVE-") {
				return []string{"custom_pii"}, nil
			}
			return nil, nil
		}),
	}
	res, err := runner.Verify(context.Background(), srv.URL, "acme/svc")
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed || res.Failed != 2 {
		t.Fatalf("expected 2 failures, got %+v", res)
	}
	feedback := SanitizeResultForBuilder(res, 0)
	if !strings.Contains(feedback, "id=dotdot-sc result=fail step=1 category=var_invalid") {
		t.Fatalf("expected var_invalid with step=1 in feedback, got:\n%s", feedback)
	}
	if !strings.Contains(feedback, "id=pii-sc result=fail step=1 category=var_dlp_blocked") {
		t.Fatalf("expected var_dlp_blocked with step=1 in feedback, got:\n%s", feedback)
	}
	if strings.Contains(feedback, "SENSITIVE-12345") || strings.Contains(feedback, "../../admin") {
		t.Fatalf("feedback leaked tainted values:\n%s", feedback)
	}

	// AuthProfileCredentialBroker must fail closed.
	cbRes, err := (&Runner{Scenarios: []Scenario{{ID: "cb-sc", AuthProfile: AuthProfileCredentialBroker, Method: http.MethodGet, Path: "/a"}}}).Verify(context.Background(), srv.URL, "acme/svc")
	if err != nil || cbRes.Passed || cbRes.Failed != 1 {
		t.Fatalf("expected credential_broker fail-closed, got %+v err=%v", cbRes, err)
	}
}

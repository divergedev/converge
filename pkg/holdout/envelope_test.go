package holdout

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func testKeyPair(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return priv
}

func testDynamicBundle() *convergev1.HoldoutBundle {
	return &convergev1.HoldoutBundle{
		SchemaVersion: BundleSchemaVersion,
		Suite:         "shell-bff-boundary",
		Semver:        "1.0.0",
		TargetMode:    convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW,
		Provenance: &convergev1.HoldoutProvenance{
			GitlabProjectId:   "99999",
			GitlabProjectPath: "acme-holdouts/factory-holdouts",
			CommitSha:         "0123456789abcdef0123456789abcdef01234567",
			Ref:               "refs/heads/main",
			MrIid:             "12",
			BuiltAt:           timestamppb.New(time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)),
		},
		Scenarios: []*convergev1.HoldoutScenario{
			{
				Id:          "sbff.02_rpc",
				RepoPattern: "acme/platform/shell-bff",
				Method:      convergev1.HttpMethod_HTTP_METHOD_POST,
				Path:        "/api/rpc/tenant/acme.tenant.v1.TenantService/GetTenant",
				Headers: []*convergev1.HoldoutHeader{
					{Name: "X-Custom", Value: "b"},
					{Name: "Content-Type", Value: "application/json"},
					{Name: "X-Custom", Value: "a"},
				},
				Body:       []byte("{}"),
				MaxLatency: durationpb.New(2 * time.Second),
				Assertions: []*convergev1.HoldoutAssertion{
					{Kind: &convergev1.HoldoutAssertion_ExpectStatus{ExpectStatus: 401}},
					{Kind: &convergev1.HoldoutAssertion_ForbidSubstring{ForbidSubstring: "tenantId"}},
				},
			},
			{
				Id:          "sbff.01_healthz",
				RepoPattern: "acme/platform/shell-bff",
				Method:      convergev1.HttpMethod_HTTP_METHOD_GET,
				Path:        "/healthz",
				MaxLatency:  durationpb.New(2 * time.Second),
				Assertions: []*convergev1.HoldoutAssertion{
					{Kind: &convergev1.HoldoutAssertion_ExpectStatus{ExpectStatus: 200}},
					{Kind: &convergev1.HoldoutAssertion_ForbidSubstring{ForbidSubstring: "panic"}},
				},
			},
		},
	}
}

func signWith(priv *ecdsa.PrivateKey) func([]byte) ([]byte, error) {
	return func(digest []byte) ([]byte, error) {
		return ecdsa.SignASN1(rand.Reader, priv, digest)
	}
}

func TestEnvelope_BuildVerifyAndDeterminism(t *testing.T) {
	priv := testKeyPair(t)
	b1 := testDynamicBundle()

	raw1, sha1, err := BuildSignedEnvelope(b1, "untrusted-informational-key-id", func(d []byte) ([]byte, error) {
		return ecdsa.SignASN1(rand.Reader, priv, d)
	})
	if err != nil {
		t.Fatalf("BuildSignedEnvelope: %v", err)
	}

	// Deterministic payload bytes regardless of input ordering.
	b2 := testDynamicBundle()
	b2.Scenarios[0], b2.Scenarios[1] = b2.Scenarios[1], b2.Scenarios[0]
	n1, err := NormalizeBundle(b1)
	if err != nil {
		t.Fatalf("NormalizeBundle(b1): %v", err)
	}
	n2, err := NormalizeBundle(b2)
	if err != nil {
		t.Fatalf("NormalizeBundle(b2): %v", err)
	}
	p1, _ := MarshalBundleDeterministic(n1)
	p2, _ := MarshalBundleDeterministic(n2)
	if !bytes.Equal(p1, p2) {
		t.Fatalf("expected identical deterministic payload bytes for reordered inputs")
	}

	gotBundle, gotEnv, err := VerifyAndDecodeEnvelope(raw1, sha1, &priv.PublicKey, DefaultMaxScenarios)
	if err != nil {
		t.Fatalf("VerifyAndDecodeEnvelope: %v", err)
	}
	if gotEnv.GetPayloadType() != EnvelopePayloadType {
		t.Fatalf("unexpected payload type: %q", gotEnv.GetPayloadType())
	}
	if len(gotBundle.GetScenarios()) != 2 || gotBundle.GetScenarios()[0].GetId() != "sbff.01_healthz" {
		t.Fatalf("expected normalized scenario order, got %+v", gotBundle.GetScenarios())
	}
	if gotBundle.GetScenarios()[1].GetHeaders()[0].GetName() != "Content-Type" {
		t.Fatalf("expected normalized header order, got %+v", gotBundle.GetScenarios()[1].GetHeaders())
	}

	// Convert to executable scenarios and verify multi-value headers + ExtraHeaders work.
	scenarios, err := BundleToScenarios(gotBundle)
	if err != nil {
		t.Fatalf("BundleToScenarios: %v", err)
	}
	var gotCustom []string
	var gotEnvHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		gotCustom = r.Header.Values("X-Custom")
		gotEnvHeader = r.Header.Get("x-diverge-env")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	runner := &Runner{
		Scenarios:    scenarios,
		ExtraHeaders: map[string]string{"x-diverge-env": "factory-pg-123"},
	}
	res, err := runner.Verify(t.Context(), srv.URL, "acme/platform/shell-bff")
	if err != nil {
		t.Fatalf("Runner.Verify: %v", err)
	}
	if !res.Passed || res.Executed != 2 || res.Failed != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(gotCustom) != 2 || gotCustom[0] != "a" || gotCustom[1] != "b" {
		t.Fatalf("expected preserved sorted multi-value headers [a b], got %v", gotCustom)
	}
	if gotEnvHeader != "factory-pg-123" {
		t.Fatalf("expected x-diverge-env header, got %q", gotEnvHeader)
	}
}

func TestEnvelope_FailClosedSecurityChecks(t *testing.T) {
	priv := testKeyPair(t)
	other := testKeyPair(t)
	raw, sha, err := BuildSignedEnvelope(testDynamicBundle(), "key-1", signWith(priv))
	if err != nil {
		t.Fatalf("BuildSignedEnvelope: %v", err)
	}

	// Wrong SHA-256
	if _, _, err := VerifyAndDecodeEnvelope(raw, "0"+sha[1:], &priv.PublicKey, 0); !errors.Is(err, ErrBundleSHA256Mismatch) {
		t.Fatalf("expected ErrBundleSHA256Mismatch, got %v", err)
	}

	// Nil public key
	if _, _, err := VerifyAndDecodeEnvelope(raw, sha, nil, 0); !errors.Is(err, ErrSignaturePublicKeyRequired) {
		t.Fatalf("expected ErrSignaturePublicKeyRequired, got %v", err)
	}

	// Wrong public key
	if _, _, err := VerifyAndDecodeEnvelope(raw, sha, &other.PublicKey, 0); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on wrong key, got %v", err)
	}

	// Unknown field on outer envelope
	withOuterUnknown := append([]byte(nil), raw...)
	withOuterUnknown = protowire.AppendTag(withOuterUnknown, 99, protowire.VarintType)
	withOuterUnknown = protowire.AppendVarint(withOuterUnknown, 1)
	if _, _, err := VerifyAndDecodeEnvelope(withOuterUnknown, ComputeBundleSHA256(withOuterUnknown), &priv.PublicKey, 0); !errors.Is(err, ErrEnvelopeUnknownField) {
		t.Fatalf("expected ErrEnvelopeUnknownField for outer envelope, got %v", err)
	}

	// Unknown field nested inside signed HoldoutBundle payload
	norm, _ := NormalizeBundle(testDynamicBundle())
	nestedPayload, _ := MarshalBundleDeterministic(norm)
	nestedPayload = protowire.AppendTag(nestedPayload, 77, protowire.VarintType)
	nestedPayload = protowire.AppendVarint(nestedPayload, 42)
	pae := DSSEPAE(EnvelopePayloadType, nestedPayload)
	sum := sha256.Sum256(pae)
	sigBytes, _ := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	nestedEnv, _ := proto.Marshal(&convergev1.SignedHoldoutEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		PayloadType:   EnvelopePayloadType,
		Payload:       nestedPayload,
		Signatures: []*convergev1.EnvelopeSignature{{
			Algorithm: AlgorithmECSignP256SHA256,
			Sig:       sigBytes,
		}},
	})
	if _, _, err := VerifyAndDecodeEnvelope(nestedEnv, ComputeBundleSHA256(nestedEnv), &priv.PublicKey, 0); !errors.Is(err, ErrEnvelopeUnknownField) {
		t.Fatalf("expected ErrEnvelopeUnknownField for nested bundle, got %v", err)
	}

	// Tampered payload with original signature
	var env convergev1.SignedHoldoutEnvelope
	_ = proto.Unmarshal(raw, &env)
	env.Payload = append([]byte(nil), env.Payload...)
	env.Payload[len(env.Payload)-1] ^= 0xff
	tamperedEnv, _ := MarshalEnvelopeDeterministic(&env)
	if _, _, err := VerifyAndDecodeEnvelope(tamperedEnv, ComputeBundleSHA256(tamperedEnv), &priv.PublicKey, 0); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on tampered payload, got %v", err)
	}
}

func TestValidateBundle_RejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*convergev1.HoldoutBundle)
		want   error
	}{
		{
			name:   "non_opaque_url_id",
			mutate: func(b *convergev1.HoldoutBundle) { b.Scenarios[0].Id = "https://bad.example" },
			want:   ErrScenarioIDInvalid,
		},
		{
			name:   "uppercase_id",
			mutate: func(b *convergev1.HoldoutBundle) { b.Scenarios[0].Id = "Bad_ID" },
			want:   ErrScenarioIDInvalid,
		},
		{
			name: "banned_authorization_header",
			mutate: func(b *convergev1.HoldoutBundle) {
				b.Scenarios[0].Headers = []*convergev1.HoldoutHeader{{Name: "Authorization", Value: "Bearer secret"}}
			},
			want: ErrHeaderBanned,
		},
		{
			name: "banned_cookie_header",
			mutate: func(b *convergev1.HoldoutBundle) {
				b.Scenarios[0].Headers = []*convergev1.HoldoutHeader{{Name: "cookie", Value: "sid=123"}}
			},
			want: ErrHeaderBanned,
		},
		{
			name: "dynamic_preview_with_target_url",
			mutate: func(b *convergev1.HoldoutBundle) {
				b.TargetMode = convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW
				b.TargetUrl = "https://previews.example.com"
			},
			want: ErrBundleInvalid,
		},
		{
			name: "static_url_without_target_url",
			mutate: func(b *convergev1.HoldoutBundle) {
				b.TargetMode = convergev1.TargetMode_TARGET_MODE_STATIC_URL
				b.TargetUrl = ""
			},
			want: ErrBundleInvalid,
		},
		{
			name: "duplicate_scenario_ids",
			mutate: func(b *convergev1.HoldoutBundle) {
				b.Scenarios[1].Id = b.Scenarios[0].Id
			},
			want: ErrBundleInvalid,
		},
		{
			name: "multiple_expect_status",
			mutate: func(b *convergev1.HoldoutBundle) {
				b.Scenarios[0].Assertions = append(b.Scenarios[0].Assertions, &convergev1.HoldoutAssertion{
					Kind: &convergev1.HoldoutAssertion_ExpectStatus{ExpectStatus: 200},
				})
			},
			want: ErrBundleInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := testDynamicBundle()
			tc.mutate(b)
			if err := ValidateBundle(b, DefaultMaxScenarios); !errors.Is(err, tc.want) {
				t.Fatalf("ValidateBundle(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

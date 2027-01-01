package holdout

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	// EnvelopeSchemaVersion is the only supported SignedHoldoutEnvelope schema version.
	EnvelopeSchemaVersion = uint32(1)
	// BundleSchemaVersion is the legacy v1 HoldoutBundle schema version.
	BundleSchemaVersion = uint32(1)
	// BundleSchemaVersionV2 is the multi-step HoldoutBundle schema version.
	BundleSchemaVersionV2 = uint32(2)
	// MaxStepsPerScenario bounds HoldoutScenario.steps in schema_version 2 bundles.
	MaxStepsPerScenario = 16
	// MaxWaitStepsPerScenario bounds WaitConditionStep entries per scenario.
	MaxWaitStepsPerScenario = 2
	// MaxExtractionsPerStep bounds VariableExtraction entries per HttpStep / poll.
	MaxExtractionsPerStep = 4
	// MaxExtractionsPerScenario bounds total VariableExtraction entries per scenario.
	MaxExtractionsPerScenario = 8
	// MinWaitInterval is the minimum allowed WaitConditionStep.interval.
	MinWaitInterval = time.Second
	// MaxWaitInterval is the maximum allowed WaitConditionStep.interval.
	MaxWaitInterval = 15 * time.Second
	// MinWaitTimeout is the minimum allowed WaitConditionStep.timeout.
	MinWaitTimeout = 5 * time.Second
	// MaxWaitTimeout is the maximum allowed WaitConditionStep.timeout.
	MaxWaitTimeout = 120 * time.Second
	// EnvelopePayloadType identifies the serialized HoldoutBundle payload inside DSSE PAE.
	EnvelopePayloadType = "application/vnd.converge.holdout.v1+protobuf"
	// AlgorithmECSignP256SHA256 matches Cloud KMS asymmetric ECDSA P-256 SHA-256 signing.
	AlgorithmECSignP256SHA256 = "EC_SIGN_P256_SHA256"
	// DefaultMaxBundleBytes bounds the maximum serialized SignedHoldoutEnvelope size.
	DefaultMaxBundleBytes = int64(2 << 20)
	// DefaultMaxScenarios bounds the number of scenarios permitted in one HoldoutBundle.
	DefaultMaxScenarios = 64
)

var (
	// ErrEnvelopeInvalid is returned when SignedHoldoutEnvelope structure or metadata is invalid.
	ErrEnvelopeInvalid = errors.New("holdout: invalid signed holdout envelope")
	// ErrEnvelopeUnknownField is returned when proto3 unknown fields are present in an envelope or bundle.
	ErrEnvelopeUnknownField = errors.New("holdout: unknown protobuf field rejected")
	// ErrSignaturePublicKeyRequired is returned when signature verification is invoked without a pinned public key.
	ErrSignaturePublicKeyRequired = errors.New("holdout: pinned ECDSA public key is required")
	// ErrSignatureInvalid is returned when no valid EC_SIGN_P256_SHA256 signature matches the DSSE PAE payload.
	ErrSignatureInvalid = errors.New("holdout: invalid envelope signature")
	// ErrBundleInvalid is returned when HoldoutBundle fails structural validation.
	ErrBundleInvalid = errors.New("holdout: invalid holdout bundle")
	// ErrScenarioIDInvalid is returned when a scenario ID is not opaque or violates naming constraints.
	ErrScenarioIDInvalid = errors.New("holdout: scenario id must be opaque (^[a-z0-9][a-z0-9._-]{1,62}$)")
	// ErrHeaderBanned is returned when a holdout scenario includes a credential-bearing header.
	ErrHeaderBanned = errors.New("holdout: credential-bearing header is disallowed in holdout bundle")

	opaqueScenarioIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	varNameRe          = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	allowedExtractHeaders = map[string]bool{
		"location":         true,
		"etag":             true,
		"x-request-id":     true,
		"x-correlation-id": true,
	}
)

// DSSEPAE computes standard DSSE v1 Pre-Authentication Encoding over (payloadType, payload).
func DSSEPAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("DSSEv1 ")
	b.WriteString(strconv.Itoa(len(payloadType)))
	b.WriteByte(' ')
	b.WriteString(payloadType)
	b.WriteByte(' ')
	b.WriteString(strconv.Itoa(len(payload)))
	b.WriteByte(' ')
	b.Write(payload)
	return b.Bytes()
}

// IsOpaqueScenarioID checks that id is safe to return in sanitized builder feedback.
func IsOpaqueScenarioID(id string) bool {
	if !opaqueScenarioIDRe.MatchString(id) {
		return false
	}
	return !containsURLIndicator(id)
}

// CheckNoUnknownFields recursively rejects proto3 unknown fields across singular, repeated, and map message fields.
func CheckNoUnknownFields(m proto.Message) error {
	if m == nil {
		return nil
	}
	return checkMessageNoUnknown(m.ProtoReflect(), "")
}

func checkMessageNoUnknown(msg protoreflect.Message, path string) error {
	if !msg.IsValid() {
		return nil
	}
	if len(msg.GetUnknown()) > 0 {
		if path == "" {
			path = string(msg.Descriptor().FullName())
		}
		return fmt.Errorf("%w: %s", ErrEnvelopeUnknownField, path)
	}
	var errOut error
	msg.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind && fd.Kind() != protoreflect.GroupKind {
			return true
		}
		fieldPath := string(fd.Name())
		if path != "" {
			fieldPath = path + "." + fieldPath
		}
		switch {
		case fd.IsList():
			list := v.List()
			for i := 0; i < list.Len(); i++ {
				if err := checkMessageNoUnknown(list.Get(i).Message(), fmt.Sprintf("%s[%d]", fieldPath, i)); err != nil {
					errOut = err
					return false
				}
			}
		case fd.IsMap():
			if fd.MapValue().Kind() != protoreflect.MessageKind && fd.MapValue().Kind() != protoreflect.GroupKind {
				return true
			}
			v.Map().Range(func(mk protoreflect.MapKey, mv protoreflect.Value) bool {
				if err := checkMessageNoUnknown(mv.Message(), fmt.Sprintf("%s[%v]", fieldPath, mk.Interface())); err != nil {
					errOut = err
					return false
				}
				return true
			})
			if errOut != nil {
				return false
			}
		default:
			if err := checkMessageNoUnknown(v.Message(), fieldPath); err != nil {
				errOut = err
				return false
			}
		}
		return true
	})
	return errOut
}

func sortHoldoutHeaders(headers []*convergev1.HoldoutHeader) {
	sort.SliceStable(headers, func(i, j int) bool {
		li := strings.ToLower(strings.TrimSpace(headers[i].GetName()))
		lj := strings.ToLower(strings.TrimSpace(headers[j].GetName()))
		if li != lj {
			return li < lj
		}
		if headers[i].GetName() != headers[j].GetName() {
			return headers[i].GetName() < headers[j].GetName()
		}
		return headers[i].GetValue() < headers[j].GetValue()
	})
}

func sortExtractions(exts []*convergev1.VariableExtraction) {
	sort.SliceStable(exts, func(i, j int) bool {
		return exts[i].GetVarName() < exts[j].GetVarName()
	})
}

// NormalizeBundle clones b, recursively sorts headers and extractions deterministically
// (preserving step and assertion order), sorts scenarios by id, and validates invariants.
func NormalizeBundle(b *convergev1.HoldoutBundle) (*convergev1.HoldoutBundle, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: bundle is nil", ErrBundleInvalid)
	}
	cloned := proto.Clone(b).(*convergev1.HoldoutBundle)
	for _, sc := range cloned.GetScenarios() {
		if sc == nil {
			continue
		}
		sortHoldoutHeaders(sc.GetHeaders())
		for _, st := range sc.GetSteps() {
			if st == nil {
				continue
			}
			switch k := st.GetKind().(type) {
			case *convergev1.HoldoutStep_Http:
				if k.Http != nil {
					sortHoldoutHeaders(k.Http.GetHeaders())
					sortExtractions(k.Http.GetExtractions())
				}
			case *convergev1.HoldoutStep_WaitCondition:
				if k.WaitCondition != nil && k.WaitCondition.GetPoll() != nil {
					sortHoldoutHeaders(k.WaitCondition.GetPoll().GetHeaders())
					sortExtractions(k.WaitCondition.GetPoll().GetExtractions())
				}
			}
		}
	}
	scenarios := cloned.GetScenarios()
	sort.SliceStable(scenarios, func(i, j int) bool {
		return scenarios[i].GetId() < scenarios[j].GetId()
	})
	if err := ValidateBundle(cloned, DefaultMaxScenarios); err != nil {
		return nil, err
	}
	return cloned, nil
}

// MarshalBundleDeterministic serializes a HoldoutBundle with deterministic protobuf marshaling.
func MarshalBundleDeterministic(b *convergev1.HoldoutBundle) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(b)
}

// MarshalEnvelopeDeterministic serializes a SignedHoldoutEnvelope with deterministic protobuf marshaling.
func MarshalEnvelopeDeterministic(env *convergev1.SignedHoldoutEnvelope) ([]byte, error) {
	return proto.MarshalOptions{Deterministic: true}.Marshal(env)
}

// BuildSignedEnvelope normalizes and marshals b, signs SHA-256(DSSEPAE(payload_type, payload)),
// and returns the deterministic serialized envelope bytes plus lowercase hex SHA-256 digest.
func BuildSignedEnvelope(b *convergev1.HoldoutBundle, keyID string, signDigest func(sha256Digest []byte) ([]byte, error)) ([]byte, string, error) {
	if signDigest == nil {
		return nil, "", errors.New("holdout: signDigest callback is required")
	}
	norm, err := NormalizeBundle(b)
	if err != nil {
		return nil, "", err
	}
	payload, err := MarshalBundleDeterministic(norm)
	if err != nil {
		return nil, "", fmt.Errorf("holdout: marshal bundle: %w", err)
	}
	pae := DSSEPAE(EnvelopePayloadType, payload)
	sum := sha256.Sum256(pae)
	sigBytes, err := signDigest(sum[:])
	if err != nil {
		return nil, "", fmt.Errorf("holdout: sign envelope digest: %w", err)
	}
	if len(sigBytes) == 0 {
		return nil, "", fmt.Errorf("%w: empty signature returned", ErrSignatureInvalid)
	}
	env := &convergev1.SignedHoldoutEnvelope{
		SchemaVersion: EnvelopeSchemaVersion,
		PayloadType:   EnvelopePayloadType,
		Payload:       payload,
		Signatures: []*convergev1.EnvelopeSignature{{
			KeyId:     strings.TrimSpace(keyID),
			Algorithm: AlgorithmECSignP256SHA256,
			Sig:       sigBytes,
		}},
	}
	raw, err := MarshalEnvelopeDeterministic(env)
	if err != nil {
		return nil, "", fmt.Errorf("holdout: marshal envelope: %w", err)
	}
	return raw, ComputeBundleSHA256(raw), nil
}

// ValidateBundle checks structural and security invariants on a HoldoutBundle.
func ValidateBundle(b *convergev1.HoldoutBundle, maxScenarios int) error {
	if b == nil {
		return fmt.Errorf("%w: bundle is nil", ErrBundleInvalid)
	}
	if maxScenarios <= 0 {
		maxScenarios = DefaultMaxScenarios
	}
	if b.GetSchemaVersion() != BundleSchemaVersion && b.GetSchemaVersion() != BundleSchemaVersionV2 {
		return fmt.Errorf("%w: unsupported schema_version %d (expected %d or %d)", ErrBundleInvalid, b.GetSchemaVersion(), BundleSchemaVersion, BundleSchemaVersionV2)
	}
	if strings.TrimSpace(b.GetSuite()) == "" {
		return fmt.Errorf("%w: suite is required", ErrBundleInvalid)
	}
	if strings.TrimSpace(b.GetSemver()) == "" {
		return fmt.Errorf("%w: semver is required", ErrBundleInvalid)
	}
	targetURL := strings.TrimSpace(b.GetTargetUrl())
	switch b.GetTargetMode() {
	case convergev1.TargetMode_TARGET_MODE_STATIC_URL:
		if targetURL == "" {
			return fmt.Errorf("%w: target_url is required when target_mode is STATIC_URL", ErrBundleInvalid)
		}
		if _, err := url.Parse(targetURL); err != nil {
			return fmt.Errorf("%w: invalid target_url: %v", ErrBundleInvalid, err)
		}
	case convergev1.TargetMode_TARGET_MODE_DYNAMIC_PREVIEW:
		if targetURL != "" {
			return fmt.Errorf("%w: target_url must be empty when target_mode is DYNAMIC_PREVIEW", ErrBundleInvalid)
		}
	default:
		return fmt.Errorf("%w: unsupported target_mode %s", ErrBundleInvalid, b.GetTargetMode())
	}

	scenarios := b.GetScenarios()
	if len(scenarios) == 0 {
		return fmt.Errorf("%w: at least one scenario is required", ErrBundleInvalid)
	}
	if len(scenarios) > maxScenarios {
		return fmt.Errorf("%w: %d scenarios exceeds limit %d", ErrBundleInvalid, len(scenarios), maxScenarios)
	}

	seen := make(map[string]struct{}, len(scenarios))
	for i, sc := range scenarios {
		if sc == nil {
			return fmt.Errorf("%w: scenario[%d] is nil", ErrBundleInvalid, i)
		}
		id := sc.GetId()
		if !IsOpaqueScenarioID(id) {
			return fmt.Errorf("%w: scenario[%d] %q", ErrScenarioIDInvalid, i, id)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("%w: duplicate scenario id %q", ErrBundleInvalid, id)
		}
		seen[id] = struct{}{}

		switch sc.GetAuthProfile() {
		case convergev1.AuthProfile_AUTH_PROFILE_UNSPECIFIED,
			convergev1.AuthProfile_AUTH_PROFILE_NONE,
			convergev1.AuthProfile_AUTH_PROFILE_CREDENTIAL_BROKER:
		default:
			return fmt.Errorf("%w: scenario[%d] (%s): unsupported auth_profile %s", ErrBundleInvalid, i, id, sc.GetAuthProfile())
		}

		steps := sc.GetSteps()
		if b.GetSchemaVersion() == BundleSchemaVersion {
			if len(steps) > 0 {
				return fmt.Errorf("%w: scenario[%d] (%s): steps are not permitted in schema_version 1", ErrBundleInvalid, i, id)
			}
			if err := validateLegacyScenarioFields(i, id, sc); err != nil {
				return err
			}
			continue
		}

		// schema_version == 2: strict XOR between legacy single-request and multi-step mode.
		hasLegacy := sc.GetMethod() != convergev1.HttpMethod_HTTP_METHOD_UNSPECIFIED ||
			sc.GetPath() != "" ||
			len(sc.GetHeaders()) > 0 ||
			len(sc.GetBody()) > 0 ||
			len(sc.GetAssertions()) > 0 ||
			sc.GetMaxLatency() != nil
		hasSteps := len(steps) > 0
		if hasLegacy && hasSteps {
			return fmt.Errorf("%w: scenario[%d] (%s): cannot combine legacy fields with steps", ErrBundleInvalid, i, id)
		}
		if !hasLegacy && !hasSteps {
			return fmt.Errorf("%w: scenario[%d] (%s): must specify either legacy fields or steps", ErrBundleInvalid, i, id)
		}
		if hasLegacy {
			if err := validateLegacyScenarioFields(i, id, sc); err != nil {
				return err
			}
			continue
		}
		if err := validateScenarioSteps(i, id, steps); err != nil {
			return err
		}
	}
	return nil
}

func validateHeaders(ctxLabel string, headers []*convergev1.HoldoutHeader) error {
	for _, h := range headers {
		name := strings.TrimSpace(h.GetName())
		if name == "" {
			return fmt.Errorf("%w: %s: empty header name", ErrBundleInvalid, ctxLabel)
		}
		if IsBannedHeader(name) {
			return fmt.Errorf("%w: %s: %q", ErrHeaderBanned, ctxLabel, name)
		}
		if strings.ContainsAny(h.GetName()+h.GetValue(), "\r\n") {
			return fmt.Errorf("%w: %s: header contains CRLF", ErrBundleInvalid, ctxLabel)
		}
		if strings.Contains(h.GetName(), "{{") || strings.Contains(h.GetValue(), "{{") {
			return fmt.Errorf("%w: %s: variable substitution forbidden in headers", ErrBundleInvalid, ctxLabel)
		}
	}
	return nil
}

func validateAssertions(ctxLabel string, assertions []*convergev1.HoldoutAssertion) error {
	expectCount := 0
	for j, a := range assertions {
		if a == nil {
			return fmt.Errorf("%w: %s: assertion[%d] is nil", ErrBundleInvalid, ctxLabel, j)
		}
		switch k := a.GetKind().(type) {
		case *convergev1.HoldoutAssertion_ExpectStatus:
			expectCount++
			if expectCount > 1 {
				return fmt.Errorf("%w: %s: at most one expect_status assertion is allowed", ErrBundleInvalid, ctxLabel)
			}
			if k.ExpectStatus < 100 || k.ExpectStatus > 599 {
				return fmt.Errorf("%w: %s: expect_status %d out of range [100,599]", ErrBundleInvalid, ctxLabel, k.ExpectStatus)
			}
		case *convergev1.HoldoutAssertion_RequireSubstring:
			if k.RequireSubstring == "" {
				return fmt.Errorf("%w: %s: require_substring must be non-empty", ErrBundleInvalid, ctxLabel)
			}
		case *convergev1.HoldoutAssertion_ForbidSubstring:
			if k.ForbidSubstring == "" {
				return fmt.Errorf("%w: %s: forbid_substring must be non-empty", ErrBundleInvalid, ctxLabel)
			}
		default:
			return fmt.Errorf("%w: %s: assertion[%d] kind is required", ErrBundleInvalid, ctxLabel, j)
		}
	}
	return nil
}

func validateLegacyScenarioFields(i int, id string, sc *convergev1.HoldoutScenario) error {
	ctxLabel := fmt.Sprintf("scenario[%d] (%s)", i, id)
	if _, err := httpMethodString(sc.GetMethod()); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrBundleInvalid, ctxLabel, err)
	}
	p := sc.GetPath()
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "://") || strings.ContainsAny(p, "@\r\n") {
		return fmt.Errorf("%w: %s: path must start with '/' and disallow URL/control chars", ErrBundleInvalid, ctxLabel)
	}
	if err := validateHeaders(ctxLabel, sc.GetHeaders()); err != nil {
		return err
	}
	if sc.GetMaxLatency() != nil {
		if err := sc.GetMaxLatency().CheckValid(); err != nil {
			return fmt.Errorf("%w: %s: invalid max_latency: %v", ErrBundleInvalid, ctxLabel, err)
		}
		if sc.GetMaxLatency().AsDuration() < 0 {
			return fmt.Errorf("%w: %s: negative max_latency", ErrBundleInvalid, ctxLabel)
		}
	}
	return validateAssertions(ctxLabel, sc.GetAssertions())
}

func validateScenarioSteps(i int, id string, steps []*convergev1.HoldoutStep) error {
	if len(steps) > MaxStepsPerScenario {
		return fmt.Errorf("%w: scenario[%d] (%s): %d steps exceeds limit %d", ErrBundleInvalid, i, id, len(steps), MaxStepsPerScenario)
	}
	seenStepIDs := make(map[string]struct{}, len(steps))
	definedVars := make(map[string]struct{})
	waitCount := 0
	totalExtractions := 0
	for sIdx, st := range steps {
		if st == nil {
			return fmt.Errorf("%w: scenario[%d] (%s): step[%d] is nil", ErrBundleInvalid, i, id, sIdx)
		}
		stepID := st.GetId()
		if !IsOpaqueScenarioID(stepID) {
			return fmt.Errorf("%w: scenario[%d] (%s): step[%d] id %q", ErrScenarioIDInvalid, i, id, sIdx, stepID)
		}
		if _, dup := seenStepIDs[stepID]; dup {
			return fmt.Errorf("%w: scenario[%d] (%s): duplicate step id %q", ErrBundleInvalid, i, id, stepID)
		}
		seenStepIDs[stepID] = struct{}{}
		stepLabel := fmt.Sprintf("scenario[%d] (%s) step[%d] (%s)", i, id, sIdx, stepID)

		switch k := st.GetKind().(type) {
		case *convergev1.HoldoutStep_Http:
			if k.Http == nil {
				return fmt.Errorf("%w: %s: http step is nil", ErrBundleInvalid, stepLabel)
			}
			extVars, err := validateHTTPStep(stepLabel, k.Http, false, definedVars, &totalExtractions)
			if err != nil {
				return err
			}
			for _, v := range extVars {
				definedVars[v] = struct{}{}
			}
		case *convergev1.HoldoutStep_WaitCondition:
			waitCount++
			if waitCount > MaxWaitStepsPerScenario {
				return fmt.Errorf("%w: %s: at most %d wait_condition steps allowed per scenario", ErrBundleInvalid, stepLabel, MaxWaitStepsPerScenario)
			}
			if k.WaitCondition == nil || k.WaitCondition.GetPoll() == nil {
				return fmt.Errorf("%w: %s: wait_condition poll is required", ErrBundleInvalid, stepLabel)
			}
			if k.WaitCondition.GetInterval() == nil || k.WaitCondition.GetInterval().CheckValid() != nil {
				return fmt.Errorf("%w: %s: valid interval is required", ErrBundleInvalid, stepLabel)
			}
			interval := k.WaitCondition.GetInterval().AsDuration()
			if interval < MinWaitInterval || interval > MaxWaitInterval {
				return fmt.Errorf("%w: %s: interval %s outside [%s, %s]", ErrBundleInvalid, stepLabel, interval, MinWaitInterval, MaxWaitInterval)
			}
			if k.WaitCondition.GetTimeout() == nil || k.WaitCondition.GetTimeout().CheckValid() != nil {
				return fmt.Errorf("%w: %s: valid timeout is required", ErrBundleInvalid, stepLabel)
			}
			timeout := k.WaitCondition.GetTimeout().AsDuration()
			if timeout < MinWaitTimeout || timeout > MaxWaitTimeout {
				return fmt.Errorf("%w: %s: timeout %s outside [%s, %s]", ErrBundleInvalid, stepLabel, timeout, MinWaitTimeout, MaxWaitTimeout)
			}
			if timeout < interval {
				return fmt.Errorf("%w: %s: timeout %s must be >= interval %s", ErrBundleInvalid, stepLabel, timeout, interval)
			}
			extVars, err := validateHTTPStep(stepLabel, k.WaitCondition.GetPoll(), true, definedVars, &totalExtractions)
			if err != nil {
				return err
			}
			for _, v := range extVars {
				definedVars[v] = struct{}{}
			}
		default:
			return fmt.Errorf("%w: %s: step kind is required", ErrBundleInvalid, stepLabel)
		}
	}
	return nil
}

func validateHTTPStep(stepLabel string, st *convergev1.HttpStep, pollOnly bool, definedVars map[string]struct{}, totalExtractions *int) ([]string, error) {
	method, err := httpMethodString(st.GetMethod())
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrBundleInvalid, stepLabel, err)
	}
	if pollOnly && method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("%w: %s: wait_condition poll method must be GET or HEAD", ErrBundleInvalid, stepLabel)
	}
	p := st.GetPath()
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "://") || strings.ContainsAny(p, "@\r\n") {
		return nil, fmt.Errorf("%w: %s: path must start with '/' and disallow URL/control chars", ErrBundleInvalid, stepLabel)
	}
	if err := validateTemplateRefs(stepLabel, p, definedVars); err != nil {
		return nil, err
	}
	if err := validateTemplateRefs(stepLabel, string(st.GetBody()), definedVars); err != nil {
		return nil, err
	}
	if err := validateHeaders(stepLabel, st.GetHeaders()); err != nil {
		return nil, err
	}
	if st.GetMaxLatency() != nil {
		if err := st.GetMaxLatency().CheckValid(); err != nil {
			return nil, fmt.Errorf("%w: %s: invalid max_latency: %v", ErrBundleInvalid, stepLabel, err)
		}
		if st.GetMaxLatency().AsDuration() < 0 {
			return nil, fmt.Errorf("%w: %s: negative max_latency", ErrBundleInvalid, stepLabel)
		}
	}
	if err := validateAssertions(stepLabel, st.GetAssertions()); err != nil {
		return nil, err
	}
	exts := st.GetExtractions()
	if len(exts) > MaxExtractionsPerStep {
		return nil, fmt.Errorf("%w: %s: %d extractions exceeds per-step limit %d", ErrBundleInvalid, stepLabel, len(exts), MaxExtractionsPerStep)
	}
	*totalExtractions += len(exts)
	if *totalExtractions > MaxExtractionsPerScenario {
		return nil, fmt.Errorf("%w: %s: total extractions %d exceeds scenario limit %d", ErrBundleInvalid, stepLabel, *totalExtractions, MaxExtractionsPerScenario)
	}
	seenVars := make(map[string]struct{}, len(exts))
	out := make([]string, 0, len(exts))
	for j, ex := range exts {
		if ex == nil {
			return nil, fmt.Errorf("%w: %s: extraction[%d] is nil", ErrBundleInvalid, stepLabel, j)
		}
		vn := ex.GetVarName()
		if !varNameRe.MatchString(vn) {
			return nil, fmt.Errorf("%w: %s: invalid var_name %q", ErrBundleInvalid, stepLabel, vn)
		}
		if _, dup := seenVars[vn]; dup {
			return nil, fmt.Errorf("%w: %s: duplicate var_name %q in step", ErrBundleInvalid, stepLabel, vn)
		}
		seenVars[vn] = struct{}{}
		switch src := ex.GetSource().(type) {
		case *convergev1.VariableExtraction_JsonPath:
			if err := ValidateJSONPath(src.JsonPath); err != nil {
				return nil, fmt.Errorf("%w: %s: extraction[%d] (%s): %v", ErrBundleInvalid, stepLabel, j, vn, err)
			}
		case *convergev1.VariableExtraction_Header:
			if src.Header == nil {
				return nil, fmt.Errorf("%w: %s: extraction[%d] (%s): header source is nil", ErrBundleInvalid, stepLabel, j, vn)
			}
			hn := strings.ToLower(strings.TrimSpace(src.Header.GetHeaderName()))
			if !allowedExtractHeaders[hn] {
				return nil, fmt.Errorf("%w: %s: extraction[%d] (%s): disallowed header_name %q", ErrBundleInvalid, stepLabel, j, vn, src.Header.GetHeaderName())
			}
			if hn == "location" && !src.Header.GetLastPathSegment() {
				return nil, fmt.Errorf("%w: %s: extraction[%d] (%s): last_path_segment must be true for location header", ErrBundleInvalid, stepLabel, j, vn)
			}
		default:
			return nil, fmt.Errorf("%w: %s: extraction[%d] (%s): source is required", ErrBundleInvalid, stepLabel, j, vn)
		}
		out = append(out, vn)
	}
	return out, nil
}

func validateTemplateRefs(stepLabel, text string, definedVars map[string]struct{}) error {
	rest := text
	for {
		start := strings.Index(rest, "{{")
		if start < 0 {
			return nil
		}
		rest = rest[start+2:]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return fmt.Errorf("%w: %s: unclosed template variable", ErrBundleInvalid, stepLabel)
		}
		name := rest[:end]
		if !varNameRe.MatchString(name) {
			return fmt.Errorf("%w: %s: invalid template variable %q", ErrBundleInvalid, stepLabel, name)
		}
		if _, ok := definedVars[name]; !ok {
			return fmt.Errorf("%w: %s: undefined template variable %q", ErrBundleInvalid, stepLabel, name)
		}
		rest = rest[end+2:]
	}
}

// VerifyAndDecodeEnvelope verifies raw SHA-256, rejects unknown proto3 fields, verifies the DSSE
// EC_SIGN_P256_SHA256 signature against the config-pinned pubKey (never trusting envelope key_id),
// decodes HoldoutBundle from the signed payload bytes verbatim, and validates all invariants.
func VerifyAndDecodeEnvelope(raw []byte, expectedSHA256 string, pubKey *ecdsa.PublicKey, maxScenarios int) (*convergev1.HoldoutBundle, *convergev1.SignedHoldoutEnvelope, error) {
	if err := VerifyBundleSHA256(raw, expectedSHA256); err != nil {
		return nil, nil, err
	}
	var env convergev1.SignedHoldoutEnvelope
	if err := proto.Unmarshal(raw, &env); err != nil {
		return nil, nil, fmt.Errorf("%w: unmarshal envelope: %v", ErrEnvelopeInvalid, err)
	}
	if err := CheckNoUnknownFields(&env); err != nil {
		return nil, nil, err
	}
	if env.GetSchemaVersion() != EnvelopeSchemaVersion {
		return nil, nil, fmt.Errorf("%w: unsupported schema_version %d (expected %d)", ErrEnvelopeInvalid, env.GetSchemaVersion(), EnvelopeSchemaVersion)
	}
	if env.GetPayloadType() != EnvelopePayloadType {
		return nil, nil, fmt.Errorf("%w: unsupported payload_type %q", ErrEnvelopeInvalid, env.GetPayloadType())
	}
	if len(env.GetPayload()) == 0 {
		return nil, nil, fmt.Errorf("%w: empty payload", ErrEnvelopeInvalid)
	}
	if len(env.GetSignatures()) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one signature is required", ErrSignatureInvalid)
	}
	if pubKey == nil {
		return nil, nil, ErrSignaturePublicKeyRequired
	}

	pae := DSSEPAE(env.GetPayloadType(), env.GetPayload())
	digest := sha256.Sum256(pae)
	verified := false
	for _, sig := range env.GetSignatures() {
		if sig == nil || sig.GetAlgorithm() != AlgorithmECSignP256SHA256 || len(sig.GetSig()) == 0 {
			continue
		}
		if ecdsa.VerifyASN1(pubKey, digest[:], sig.GetSig()) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, nil, ErrSignatureInvalid
	}

	var bundle convergev1.HoldoutBundle
	if err := proto.Unmarshal(env.GetPayload(), &bundle); err != nil {
		return nil, nil, fmt.Errorf("%w: unmarshal bundle payload: %v", ErrBundleInvalid, err)
	}
	if err := CheckNoUnknownFields(&bundle); err != nil {
		return nil, nil, err
	}
	if err := ValidateBundle(&bundle, maxScenarios); err != nil {
		return nil, nil, err
	}
	return &bundle, &env, nil
}

// BundleToScenarios converts a validated HoldoutBundle into executable holdout.Scenario entries.
func BundleToScenarios(b *convergev1.HoldoutBundle) ([]Scenario, error) {
	if err := ValidateBundle(b, DefaultMaxScenarios); err != nil {
		return nil, err
	}
	out := make([]Scenario, 0, len(b.GetScenarios()))
	for _, sc := range b.GetScenarios() {
		item := Scenario{
			ID:          sc.GetId(),
			RepoPattern: sc.GetRepoPattern(),
			AuthProfile: authProfileString(sc.GetAuthProfile()),
		}
		if len(sc.GetSteps()) > 0 {
			steps := make([]Step, 0, len(sc.GetSteps()))
			for _, st := range sc.GetSteps() {
				step := Step{ID: st.GetId()}
				switch k := st.GetKind().(type) {
				case *convergev1.HoldoutStep_Http:
					hs, err := protoToHTTPStep(k.Http)
					if err != nil {
						return nil, err
					}
					step.HTTP = hs
				case *convergev1.HoldoutStep_WaitCondition:
					poll, err := protoToHTTPStep(k.WaitCondition.GetPoll())
					if err != nil {
						return nil, err
					}
					step.WaitCondition = &WaitConditionStep{
						Poll:     *poll,
						Interval: k.WaitCondition.GetInterval().AsDuration(),
						Timeout:  k.WaitCondition.GetTimeout().AsDuration(),
					}
				}
				steps = append(steps, step)
			}
			item.Steps = steps
			out = append(out, item)
			continue
		}

		method, err := httpMethodString(sc.GetMethod())
		if err != nil {
			return nil, err
		}
		headers := make([]Header, 0, len(sc.GetHeaders()))
		for _, h := range sc.GetHeaders() {
			headers = append(headers, Header{Name: h.GetName(), Value: h.GetValue()})
		}
		item.Method = method
		item.Path = sc.GetPath()
		item.HeaderList = headers
		item.Body = string(sc.GetBody())
		if sc.GetMaxLatency() != nil {
			item.MaxLatency = sc.GetMaxLatency().AsDuration()
		}
		for _, a := range sc.GetAssertions() {
			switch k := a.GetKind().(type) {
			case *convergev1.HoldoutAssertion_ExpectStatus:
				item.ExpectStatus = int(k.ExpectStatus)
			case *convergev1.HoldoutAssertion_RequireSubstring:
				item.RequireSubstrings = append(item.RequireSubstrings, k.RequireSubstring)
			case *convergev1.HoldoutAssertion_ForbidSubstring:
				item.ForbidSubstrings = append(item.ForbidSubstrings, k.ForbidSubstring)
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func protoToHTTPStep(st *convergev1.HttpStep) (*HTTPStep, error) {
	method, err := httpMethodString(st.GetMethod())
	if err != nil {
		return nil, err
	}
	headers := make([]Header, 0, len(st.GetHeaders()))
	for _, h := range st.GetHeaders() {
		headers = append(headers, Header{Name: h.GetName(), Value: h.GetValue()})
	}
	hs := &HTTPStep{
		Method:     method,
		Path:       st.GetPath(),
		HeaderList: headers,
		Body:       string(st.GetBody()),
	}
	if st.GetMaxLatency() != nil {
		hs.MaxLatency = st.GetMaxLatency().AsDuration()
	}
	for _, a := range st.GetAssertions() {
		switch k := a.GetKind().(type) {
		case *convergev1.HoldoutAssertion_ExpectStatus:
			hs.ExpectStatus = int(k.ExpectStatus)
		case *convergev1.HoldoutAssertion_RequireSubstring:
			hs.RequireSubstrings = append(hs.RequireSubstrings, k.RequireSubstring)
		case *convergev1.HoldoutAssertion_ForbidSubstring:
			hs.ForbidSubstrings = append(hs.ForbidSubstrings, k.ForbidSubstring)
		}
	}
	for _, ex := range st.GetExtractions() {
		ve := VariableExtraction{VarName: ex.GetVarName()}
		switch src := ex.GetSource().(type) {
		case *convergev1.VariableExtraction_JsonPath:
			ve.JSONPath = src.JsonPath
		case *convergev1.VariableExtraction_Header:
			ve.Header = &HeaderExtraction{
				HeaderName:      strings.ToLower(strings.TrimSpace(src.Header.GetHeaderName())),
				LastPathSegment: src.Header.GetLastPathSegment(),
			}
		}
		hs.Extractions = append(hs.Extractions, ve)
	}
	return hs, nil
}

func authProfileString(ap convergev1.AuthProfile) string {
	switch ap {
	case convergev1.AuthProfile_AUTH_PROFILE_NONE:
		return AuthProfileNone
	case convergev1.AuthProfile_AUTH_PROFILE_CREDENTIAL_BROKER:
		return AuthProfileCredentialBroker
	default:
		return ""
	}
}

func httpMethodString(m convergev1.HttpMethod) (string, error) {
	switch m {
	case convergev1.HttpMethod_HTTP_METHOD_GET:
		return http.MethodGet, nil
	case convergev1.HttpMethod_HTTP_METHOD_POST:
		return http.MethodPost, nil
	case convergev1.HttpMethod_HTTP_METHOD_PUT:
		return http.MethodPut, nil
	case convergev1.HttpMethod_HTTP_METHOD_PATCH:
		return http.MethodPatch, nil
	case convergev1.HttpMethod_HTTP_METHOD_DELETE:
		return http.MethodDelete, nil
	case convergev1.HttpMethod_HTTP_METHOD_HEAD:
		return http.MethodHead, nil
	default:
		return "", fmt.Errorf("unsupported http method %s", m)
	}
}

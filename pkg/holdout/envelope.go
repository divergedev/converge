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

	convergev1 "github.com/divergedev/converge/gen/converge/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	// EnvelopeSchemaVersion is the only supported SignedHoldoutEnvelope schema version.
	EnvelopeSchemaVersion = uint32(1)
	// BundleSchemaVersion is the only supported HoldoutBundle schema version.
	BundleSchemaVersion = uint32(1)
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

// NormalizeBundle clones b, sorts scenario headers and scenarios deterministically, and validates invariants.
func NormalizeBundle(b *convergev1.HoldoutBundle) (*convergev1.HoldoutBundle, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: bundle is nil", ErrBundleInvalid)
	}
	cloned := proto.Clone(b).(*convergev1.HoldoutBundle)
	for _, sc := range cloned.GetScenarios() {
		if sc == nil {
			continue
		}
		headers := sc.GetHeaders()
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
	if b.GetSchemaVersion() != BundleSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d (expected %d)", ErrBundleInvalid, b.GetSchemaVersion(), BundleSchemaVersion)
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

		if _, err := httpMethodString(sc.GetMethod()); err != nil {
			return fmt.Errorf("%w: scenario[%d] (%s): %v", ErrBundleInvalid, i, id, err)
		}
		p := sc.GetPath()
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "://") || strings.ContainsAny(p, "@\r\n") {
			return fmt.Errorf("%w: scenario[%d] (%s): path must start with '/' and disallow URL/control chars", ErrBundleInvalid, i, id)
		}
		for _, h := range sc.GetHeaders() {
			name := strings.TrimSpace(h.GetName())
			if name == "" {
				return fmt.Errorf("%w: scenario[%d] (%s): empty header name", ErrBundleInvalid, i, id)
			}
			if IsBannedHeader(name) {
				return fmt.Errorf("%w: scenario[%d] (%s): %q", ErrHeaderBanned, i, id, name)
			}
			if strings.ContainsAny(h.GetName()+h.GetValue(), "\r\n") {
				return fmt.Errorf("%w: scenario[%d] (%s): header contains CRLF", ErrBundleInvalid, i, id)
			}
		}
		if sc.GetMaxLatency() != nil {
			if err := sc.GetMaxLatency().CheckValid(); err != nil {
				return fmt.Errorf("%w: scenario[%d] (%s): invalid max_latency: %v", ErrBundleInvalid, i, id, err)
			}
			if sc.GetMaxLatency().AsDuration() < 0 {
				return fmt.Errorf("%w: scenario[%d] (%s): negative max_latency", ErrBundleInvalid, i, id)
			}
		}
		switch sc.GetAuthProfile() {
		case convergev1.AuthProfile_AUTH_PROFILE_UNSPECIFIED,
			convergev1.AuthProfile_AUTH_PROFILE_NONE,
			convergev1.AuthProfile_AUTH_PROFILE_CREDENTIAL_BROKER:
		default:
			return fmt.Errorf("%w: scenario[%d] (%s): unsupported auth_profile %s", ErrBundleInvalid, i, id, sc.GetAuthProfile())
		}

		expectCount := 0
		for j, a := range sc.GetAssertions() {
			if a == nil {
				return fmt.Errorf("%w: scenario[%d] (%s): assertion[%d] is nil", ErrBundleInvalid, i, id, j)
			}
			switch k := a.GetKind().(type) {
			case *convergev1.HoldoutAssertion_ExpectStatus:
				expectCount++
				if expectCount > 1 {
					return fmt.Errorf("%w: scenario[%d] (%s): at most one expect_status assertion is allowed", ErrBundleInvalid, i, id)
				}
				if k.ExpectStatus < 100 || k.ExpectStatus > 599 {
					return fmt.Errorf("%w: scenario[%d] (%s): expect_status %d out of range [100,599]", ErrBundleInvalid, i, id, k.ExpectStatus)
				}
			case *convergev1.HoldoutAssertion_RequireSubstring:
				if k.RequireSubstring == "" {
					return fmt.Errorf("%w: scenario[%d] (%s): require_substring must be non-empty", ErrBundleInvalid, i, id)
				}
			case *convergev1.HoldoutAssertion_ForbidSubstring:
				if k.ForbidSubstring == "" {
					return fmt.Errorf("%w: scenario[%d] (%s): forbid_substring must be non-empty", ErrBundleInvalid, i, id)
				}
			default:
				return fmt.Errorf("%w: scenario[%d] (%s): assertion[%d] kind is required", ErrBundleInvalid, i, id, j)
			}
		}
	}
	return nil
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
		method, err := httpMethodString(sc.GetMethod())
		if err != nil {
			return nil, err
		}
		headers := make([]Header, 0, len(sc.GetHeaders()))
		for _, h := range sc.GetHeaders() {
			headers = append(headers, Header{Name: h.GetName(), Value: h.GetValue()})
		}
		item := Scenario{
			ID:          sc.GetId(),
			RepoPattern: sc.GetRepoPattern(),
			Method:      method,
			Path:        sc.GetPath(),
			HeaderList:  headers,
			Body:        string(sc.GetBody()),
		}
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

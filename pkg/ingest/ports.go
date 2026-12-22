package ingest

import (
	"context"
	"time"

	"github.com/divergedev/converge/pkg/auth"
)

// SourceKind classifies external context sources fetched by the read broker.
type SourceKind string

const (
	SourceDesignSpec             SourceKind = "design_spec"
	SourceIssueTracker           SourceKind = "issue_tracker"
	SourceWikiDoc                SourceKind = "wiki_doc"
	SourceVCSChange              SourceKind = "vcs_change"
	SourceIncidentAlert          SourceKind = "incident_alert"
	SourceAPIContract            SourceKind = "api_contract"
	SourceUpload                 SourceKind = "upload"
	SourceObservabilityMetrics   SourceKind = "observability_metrics"
	SourceErrorFingerprint       SourceKind = "error_fingerprint"
	SourceWarehouseSchemaProfile SourceKind = "warehouse_schema_profile"
	SourceRuntimeEvents          SourceKind = "runtime_events"
	SourceDiagnosticBrief        SourceKind = "diagnostic_brief"
)

// IsTelemetryKind reports whether k is a Tier 1 zero-PHI telemetry SourceKind.
func IsTelemetryKind(k SourceKind) bool {
	switch k {
	case SourceObservabilityMetrics,
		SourceErrorFingerprint,
		SourceWarehouseSchemaProfile,
		SourceRuntimeEvents:
		return true
	default:
		return false
	}
}

// DataClassification labels the sensitivity tier of ingested context.
type DataClassification string

const (
	Tier1ZeroPHI        DataClassification = "tier_1_zero_phi"
	Tier2PreDeIDStaging DataClassification = "tier_2_pre_deid_staging"
	Tier3RawPHI         DataClassification = "tier_3_raw_phi"
)

// AllowlistRule restricts connector access to specific teams, tenants, and data regions.
type AllowlistRule struct {
	ID             string     `json:"id" yaml:"id"`
	ConnectorID    string     `json:"connectorId" yaml:"connector_id"`
	Kind           SourceKind `json:"kind" yaml:"kind"`
	Host           string     `json:"host" yaml:"host"`
	PathPrefix     string     `json:"pathPrefix,omitempty" yaml:"path_prefix,omitempty"`
	AllowedTeams   []string   `json:"allowedTeams,omitempty" yaml:"allowed_teams,omitempty"`
	AllowedTenants []string   `json:"allowedTenants,omitempty" yaml:"allowed_tenants,omitempty"`
	AllowedRegions []string   `json:"allowedRegions,omitempty" yaml:"allowed_regions,omitempty"`
	ReadOnly       bool       `json:"readOnly" yaml:"read_only"`
	AuthMode       string     `json:"authMode,omitempty" yaml:"auth_mode,omitempty"` // service_allowlist | delegated_user_oauth
}

// FetchRequest specifies an air-gapped read-only context attachment fetch.
type FetchRequest struct {
	MissionID      string             `json:"missionId"`
	Kind           SourceKind         `json:"kind"`
	URL            string             `json:"url"`
	Revision       string             `json:"revision,omitempty"`
	Title          string             `json:"title,omitempty"`
	Content        string             `json:"content,omitempty"`
	ContentType    string             `json:"contentType,omitempty"`
	Data           []byte             `json:"data,omitempty"`
	Team           string             `json:"team"`
	TenantID       string             `json:"tenantId,omitempty"`
	DataRegion     string             `json:"dataRegion"`
	Classification DataClassification `json:"classification,omitempty"`
	Principal      auth.Principal     `json:"principal"`
	ReadScope      auth.ReadScope     `json:"readScope"`
	DelegatedToken string             `json:"-"` // Never serialized or logged.
}

// SourceSnapshot holds a content-pinned, DLP-verified, untrusted-framed external snapshot.
type SourceSnapshot struct {
	ID                  string     `json:"id"`
	Kind                SourceKind `json:"kind"`
	CanonicalURI        string     `json:"canonicalUri"`
	ExternalRevision    string     `json:"externalRevision"`
	ContentSHA256       string     `json:"contentSha256"`
	Title               string     `json:"title"`
	SanitizedSummary    string     `json:"sanitizedSummary"`
	RawFramedText       string     `json:"rawFramedText"`
	ArtifactData        []byte     `json:"artifactData,omitempty"`
	ArtifactContentType string     `json:"artifactContentType,omitempty"`
	FetchedBy           string     `json:"fetchedBy"`
	FetchedAt           time.Time  `json:"fetchedAt"`
}

// ContextConnector fetches read-only context from an external source kind or URL.
type ContextConnector interface {
	ID() string
	Kind() SourceKind
	CanHandle(rawURL string) bool
	FetchSnapshot(ctx context.Context, req FetchRequest) (SourceSnapshot, error)
}

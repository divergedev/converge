package intake

import "github.com/divergedev/converge/pkg/converge"

// Proposal is the normalized dependency-update classification produced by intake parsers.
type Proposal struct {
	Provider   string            `json:"provider"`
	Ecosystem  string            `json:"ecosystem,omitempty"`
	UpdateType string            `json:"updateType,omitempty"` // patch | minor | major | digest | pin | unknown
	GroupSlug  string            `json:"groupSlug,omitempty"`
	IsSecurity bool              `json:"isSecurity,omitempty"`
	Priority   converge.Priority `json:"priority"`
	Packages   []string          `json:"packages,omitempty"`
}

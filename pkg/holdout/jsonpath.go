package holdout

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	// ErrJSONPathInvalid is returned when a json_path selector violates the restricted grammar.
	ErrJSONPathInvalid = errors.New("holdout: invalid json_path selector")
	// ErrJSONPathNotFound is returned when a json_path selector does not resolve to a scalar leaf.
	ErrJSONPathNotFound = errors.New("holdout: json_path did not resolve to a scalar value")

	jsonPathExprRe = regexp.MustCompile(`^\$(?:\.[A-Za-z_][A-Za-z0-9_-]*|\[[0-9]{1,4}\]){1,16}$`)
)

type jsonPathSegment struct {
	isIndex bool
	key     string
	index   int
}

// ValidateJSONPath validates expr against the restricted zero-dependency selector grammar:
// ^\$(?:\.[A-Za-z_][A-Za-z0-9_-]*|\[[0-9]{1,4}\]){1,16}$
// Wildcards, recursive descent, filters, and slices are rejected.
func ValidateJSONPath(expr string) error {
	if !jsonPathExprRe.MatchString(expr) {
		return fmt.Errorf("%w: %q", ErrJSONPathInvalid, expr)
	}
	return nil
}

func parseJSONPath(expr string) ([]jsonPathSegment, error) {
	if err := ValidateJSONPath(expr); err != nil {
		return nil, err
	}
	s := expr[1:] // skip leading '$'
	var segs []jsonPathSegment
	for len(s) > 0 {
		switch s[0] {
		case '.':
			s = s[1:]
			end := len(s)
			for i := 0; i < len(s); i++ {
				if s[i] == '.' || s[i] == '[' {
					end = i
					break
				}
			}
			segs = append(segs, jsonPathSegment{key: s[:end]})
			s = s[end:]
		case '[':
			closeIdx := strings.IndexByte(s, ']')
			if closeIdx < 0 {
				return nil, fmt.Errorf("%w: %q", ErrJSONPathInvalid, expr)
			}
			idx, err := strconv.Atoi(s[1:closeIdx])
			if err != nil || idx < 0 {
				return nil, fmt.Errorf("%w: %q", ErrJSONPathInvalid, expr)
			}
			segs = append(segs, jsonPathSegment{isIndex: true, index: idx})
			s = s[closeIdx+1:]
		default:
			return nil, fmt.Errorf("%w: %q", ErrJSONPathInvalid, expr)
		}
	}
	return segs, nil
}

// ExtractJSONScalar parses raw JSON with UseNumber() and returns the scalar string representation
// addressed by expr. Objects, arrays, and null leaves are rejected.
func ExtractJSONScalar(raw []byte, expr string) (string, error) {
	segs, err := parseJSONPath(expr)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var cur any
	if err := dec.Decode(&cur); err != nil {
		return "", fmt.Errorf("%w: invalid json: %v", ErrJSONPathNotFound, err)
	}
	for _, seg := range segs {
		if seg.isIndex {
			arr, ok := cur.([]any)
			if !ok || seg.index >= len(arr) {
				return "", fmt.Errorf("%w: index %d out of range", ErrJSONPathNotFound, seg.index)
			}
			cur = arr[seg.index]
			continue
		}
		obj, ok := cur.(map[string]any)
		if !ok {
			return "", fmt.Errorf("%w: expected object for key %q", ErrJSONPathNotFound, seg.key)
		}
		next, exists := obj[seg.key]
		if !exists {
			return "", fmt.Errorf("%w: key %q not found", ErrJSONPathNotFound, seg.key)
		}
		cur = next
	}
	switch v := cur.(type) {
	case string:
		return v, nil
	case json.Number:
		return v.String(), nil
	case bool:
		if v {
			return "true", nil
		}
		return "false", nil
	default:
		return "", fmt.Errorf("%w: leaf value is non-scalar", ErrJSONPathNotFound)
	}
}

// Package projectcontext validates user-supplied business context. These values
// are descriptive metadata and never change detection, CVSS or priority scores.
package projectcontext

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"vulman/internal/apperror"
)

func Normalize(criticality, environment string) (string, string, error) {
	criticality = strings.ToLower(strings.TrimSpace(criticality))
	environment = strings.TrimSpace(environment)
	if !slices.Contains([]string{"", "low", "normal", "high", "critical"}, criticality) {
		return "", "", apperror.New("project_criticality_invalid", "Choose a supported project criticality.")
	}
	// Preserve existing custom environment labels, including localized values.
	if !utf8.ValidString(environment) || len(environment) > 60 || strings.ContainsFunc(environment, unicode.IsControl) {
		return "", "", apperror.New("project_environment_invalid", "Use an environment label of at most 60 bytes without control characters.")
	}
	return criticality, environment, nil
}

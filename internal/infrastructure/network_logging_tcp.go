package infrastructure

import (
	"encoding/json"
	"slices"
)

// Only Network Management collectors support TCP connection logging. Legacy
// Compute subnet collection remains distinct, and a failed/partial read cannot
// establish that all connection logging is disabled. No resource names persist.
func (s *NetworkLogStatus) observeTCP(state string, raw json.RawMessage) {
	if state == "DISABLED" {
		s.observe(false)
		return
	}
	if state != "ENABLED" {
		s.markPartial("incomplete")
		return
	}
	var setting string
	if len(raw) > 0 && json.Unmarshal(raw, &setting) != nil {
		s.markPartial("unavailable")
		return
	}
	switch setting {
	case "CONNECTION_LOGGING_ENABLED", "ENABLED":
		s.observe(true)
	case "", "CONNECTION_LOGGING_DISABLED", "CONNECTION_LOGGING_UNSPECIFIED", "DISABLED": // The documented default is disabled.
		s.observe(false)
	default:
		s.markPartial("incomplete")
	}
}

func (s *NetworkLogStatus) classifyTCP(flow NetworkLogStatus) {
	if flow.Partial {
		s.markPartial(flow.Reason)
	}
	switch {
	case s.Enabled > 0:
		s.Configuration = "enabled"
	case s.Partial:
		s.Configuration = "unknown"
	case s.Inspected > 0:
		s.Configuration = "disabled"
	case s.LegacyEnabled > 0:
		s.Configuration = "legacy_only"
	default:
		s.Configuration = "no_resources"
	}
}

// This checks whether supported initiation evidence exists, rather than
// retrieving payloads or treating packet reporter direction as initiation.
const tcpInitiationLogFilter = ` AND jsonPayload.connection.protocol=6 AND ((jsonPayload.reporter="SRC" AND jsonPayload.connection_direction="EGRESS") OR (jsonPayload.reporter="DEST" AND jsonPayload.connection_direction="INGRESS"))`

func validTCPLoggingStatus(s NetworkLogStatus) bool {
	if s.Inspected != s.Enabled+s.Disabled || s.Inspected < 0 || s.Inspected > 100000 || s.Enabled < 0 || s.Disabled < 0 || s.LegacyEnabled < 0 || s.LegacyEnabled > 100000 || !slices.Contains([]string{"present", "none", "unknown"}, s.Logs) {
		return false
	}
	switch s.Configuration {
	case "enabled":
		return s.Enabled > 0
	case "unknown":
		return s.Enabled == 0 && s.Partial
	case "disabled":
		return s.Enabled == 0 && s.Inspected > 0 && !s.Partial
	case "legacy_only":
		return s.Inspected == 0 && s.LegacyEnabled > 0 && !s.Partial
	case "no_resources":
		return s.Inspected == 0 && s.LegacyEnabled == 0 && !s.Partial
	}
	return false
}

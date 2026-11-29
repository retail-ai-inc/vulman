package infrastructure

import (
	"slices"
	"time"

	"vulman/internal/apperror"
)

const maxWindowThreshold = 1000
const maxWindowSeconds = 3600

type WindowRuleSettings struct {
	Enabled       bool `json:"enabled"`
	Threshold     int  `json:"threshold"`
	WindowSeconds int  `json:"window_seconds"`
}

type WindowRulesSettings struct {
	AuthenticationFailures WindowRuleSettings `json:"authentication_failures"`
	AuthorizationDenials   WindowRuleSettings `json:"authorization_denials"`
	PolicyDenials          WindowRuleSettings `json:"policy_denials"`
	PortScan               WindowRuleSettings `json:"port_scan"`
}

// A missing field is an older project/run, rather than an opt-out. Returning a
// value also prevents a caller's later edits from changing a frozen run policy.
func effectiveWindowRules(settings *WindowRulesSettings) WindowRulesSettings {
	if settings != nil {
		copy := *settings
		if copy.PolicyDenials == (WindowRuleSettings{}) {
			copy.PolicyDenials = WindowRuleSettings{Enabled: true, Threshold: 5, WindowSeconds: 60}
		}
		if copy.PortScan == (WindowRuleSettings{}) {
			copy.PortScan = WindowRuleSettings{Enabled: true, Threshold: 20, WindowSeconds: 60}
		}
		return copy
	}
	return WindowRulesSettings{
		AuthenticationFailures: WindowRuleSettings{Enabled: true, Threshold: 10, WindowSeconds: 60},
		AuthorizationDenials:   WindowRuleSettings{Enabled: true, Threshold: 20, WindowSeconds: 60},
		PolicyDenials:          WindowRuleSettings{Enabled: true, Threshold: 5, WindowSeconds: 60},
		PortScan:               WindowRuleSettings{Enabled: true, Threshold: 20, WindowSeconds: 60},
	}
}

func validateWindowRules(settings WindowRulesSettings) error {
	settings = effectiveWindowRules(&settings)
	for _, rule := range []WindowRuleSettings{settings.AuthenticationFailures, settings.AuthorizationDenials, settings.PolicyDenials} {
		if rule.Threshold < 1 || rule.Threshold > maxWindowThreshold || rule.WindowSeconds < 1 || rule.WindowSeconds > maxWindowSeconds {
			return apperror.New("infra_window_rules_invalid", "Choose a threshold from 1 to 1,000 events and a window from 1 to 3,600 seconds for each windowed rule.")
		}
	}
	if settings.PortScan.Threshold < 2 || settings.PortScan.Threshold > maxWindowThreshold || settings.PortScan.WindowSeconds < 1 || settings.PortScan.WindowSeconds > maxWindowSeconds {
		return apperror.New("infra_port_scan_invalid", "Choose 2 to 1,000 distinct destination ports and a window from 1 to 3,600 seconds for port-scan detection.")
	}
	return nil
}

func windowRuleDefinitions(settings *WindowRulesSettings) []RuleDefinition {
	config := effectiveWindowRules(settings)
	rules := make([]RuleDefinition, 0, 4)
	for _, definition := range detectionRules {
		var selected WindowRuleSettings
		switch definition.ID {
		case "authentication_failures":
			selected = config.AuthenticationFailures
		case "authorization_denials":
			selected = config.AuthorizationDenials
		case "policy_denials":
			selected = config.PolicyDenials
		case "port_scan":
			selected = config.PortScan
		default:
			continue
		}
		if selected.Enabled {
			definition.Threshold = selected.Threshold
			definition.Window = time.Duration(selected.WindowSeconds) * time.Second
			rules = append(rules, definition)
		}
	}
	return rules
}

func windowRuleDefinitionsForRun(run Run) []RuleDefinition {
	rules := windowRuleDefinitions(run.WindowRules)
	for i := range rules {
		if rules[i].ID == "port_scan" {
			switch run.Rules {
			case "infra-5":
				rules[i].Version = 1
			case "infra-6":
				rules[i].Version = 2
			}
		}
	}
	return slices.DeleteFunc(rules, func(rule RuleDefinition) bool {
		return rule.ID == "port_scan" && !networkRun(run.Rules) || rule.ID == "policy_denials" && !networkRun(run.Rules) && run.Rules != "infra-4"
	})
}

func networkRun(version string) bool {
	return requestReplyRun(version) || version == "infra-5"
}

func requestReplyRun(version string) bool {
	return version == RulesVersion || version == "infra-15" || version == "infra-14" || version == "infra-13" || version == "infra-12" || version == "infra-11" || version == "infra-10" || version == "infra-9" || version == "infra-8" || version == "infra-7" || version == "infra-6"
}

func windowedRun(version string) bool {
	return networkRun(version) || version == "infra-4" || version == "infra-3" || version == "infra-2"
}

func windowBucketSeconds(rules []RuleDefinition) int64 {
	// Two buckets cover every enabled rule's longest window. Using its length
	// as the bucket span preserves bounded state without scanning timestamp keys.
	seconds := int64(1)
	for _, rule := range rules {
		seconds = max(seconds, int64(rule.Window/time.Second))
	}
	return seconds
}

func groupedNetworkRun(version string) bool {
	return version == RulesVersion || version == "infra-15" || version == "infra-14" || version == "infra-13" || version == "infra-12" || version == "infra-11" || version == "infra-10" || version == "infra-9" || version == "infra-8"
}

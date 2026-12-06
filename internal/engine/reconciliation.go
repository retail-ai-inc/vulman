package engine

import (
	"vulman/internal/apperror"
	"vulman/internal/model"
)

type discoveryResult uint8

const (
	discoveryUnavailable discoveryResult = iota
	discoveryStale
	discoveryComplete
)

// discoveryCoverage distinguishes completed queries from freshness warnings and
// failures. Neither enrichment nor scanner errors invalidate discovery coverage.
type discoveryCoverage map[string]map[string]discoveryResult

func (c discoveryCoverage) record(assetID, source string, err error) {
	result := discoveryComplete
	if err != nil {
		// These warnings are emitted only after a complete local query. They
		// establish which inventory was evaluated, but do not prove freshness.
		message := apperror.Public(err)
		if len(message.Causes) != 0 || !(source == "NVD" && message.Code == "local_nvd_data_is_stale_update_the_nvd_database" || source == "OSV" && message.Code == "local_osv_data_is_stale_update_the_osv_database") {
			return
		}
		result = discoveryStale
	}
	if c[assetID] == nil {
		c[assetID] = map[string]discoveryResult{}
	}
	c[assetID][source] = result
}

func (c discoveryCoverage) unassessed(prior []model.Finding, assets []model.Asset, enabled map[string]bool) []model.Finding {
	inventory := make(map[string]model.Asset, len(assets))
	for _, asset := range assets {
		inventory[asset.ID] = asset
	}
	var retained []model.Finding
	for _, finding := range prior {
		asset, exists := inventory[finding.AssetID]
		checked := c[finding.AssetID]
		keep := true
		if exists && finding.Match != "scanner" {
			if (finding.Component != asset.Name || finding.Version != asset.Version) && (checked["NVD"] != discoveryUnavailable || checked["OSV"] != discoveryUnavailable) {
				// Old inventory is no longer the subject of this assessment. Do not
				// merge its metadata into fresh results for the same asset/CVE key.
				keep = false
			} else {
				attributed, uncovered := false, false
				for _, source := range finding.Sources {
					if source == "NVD" || source == "OSV" {
						attributed = true
						uncovered = uncovered || checked[source] != discoveryComplete
					}
				}
				if attributed {
					keep = uncovered
				} else {
					// Legacy records without discovery provenance require all enabled
					// discovery sources to complete before they can be retired.
					anyEnabled, allChecked := false, true
					for key, source := range map[string]string{"nvd": "NVD", "osv": "OSV"} {
						if enabled[key] {
							anyEnabled = true
							allChecked = allChecked && checked[source] == discoveryComplete
						}
					}
					keep = !anyEnabled || !allChecked
				}
			}
		}
		if keep {
			retained = append(retained, finding)
		}
	}
	return retained
}

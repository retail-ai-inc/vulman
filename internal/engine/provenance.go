package engine

import (
	"vulman/internal/cvss"
	"vulman/internal/model"
)

// A successful refresh may omit optional CVSS fields that an older observation
// supplied. Keep that dated provenance only for the same advisory, component,
// version, repository/folder, and lockfile-evidence kind. Finding severity,
// applicability, scope selection, and removal remain authoritative in the run.
func retainCVSSProvenance(current, previous []model.Finding) {
	type identity struct {
		asset, id, component, version, target, repository, path string
		generated                                               bool
	}
	key := func(f model.Finding) identity {
		return identity{f.AssetID, f.ID, f.Component, f.Version, f.ScanTarget, f.ScanRepository, f.ScanPath, f.GeneratedLockfile}
	}
	prior := map[identity][]cvss.Assessment{}
	for _, f := range previous {
		if len(f.CVSS) > 0 {
			prior[key(f)] = cvss.Merge(prior[key(f)], f.CVSS)
		}
	}
	for i := range current {
		if old := prior[key(current[i])]; len(old) > 0 {
			current[i].CVSS = cvss.Merge(current[i].CVSS, old)
		}
	}
}

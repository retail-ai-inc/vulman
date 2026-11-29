package sources

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"vulman/internal/cvedb"
	"vulman/internal/cvss"
	"vulman/internal/model"
	"vulman/internal/nvddb"
	"vulman/internal/osvdb"
)

const provenanceCVE = `{"cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED","datePublished":"2026-01-01T00:00:00Z","dateUpdated":"2026-01-03T00:00:00Z"},"containers":{"cna":{"providerMetadata":{"shortName":"example-CNA","dateUpdated":"2026-01-02T00:00:00Z"},"metrics":[{"scenarios":[{"lang":"en","value":"authenticated deployment"}],"cvssV3_1":{"version":"3.1","baseScore":7.5,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]},"adp":[{"providerMetadata":{"shortName":"example-ADP"},"metrics":[{"cvssV4_0":{"version":"4.0","baseScore":8.7,"vectorString":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}]}]}}`

func TestNVDProvenancePreservesAllIssuersAndSelectedZero(t *testing.T) {
	var record nvddb.Record
	if err := json.Unmarshal([]byte(`{"id":"CVE-2026-0001","published":"2026-01-01T00:00:00.000","lastModified":"2026-01-02T00:00:00.000","metrics":{"cvssMetricV40":[{"source":"one","type":"Primary","cvssData":{"version":"4.0","baseScore":0}}],"cvssMetricV31":[{"source":"two","type":"Secondary","cvssData":{"version":"3.1","baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},{"source":"three","cvssData":{"baseScore":7.5}}]}}`), &record); err != nil {
		t.Fatal(err)
	}
	finding := nvdFinding(record, model.Asset{ID: "component"}, "review")
	if len(finding.CVSS) != 3 || finding.Score != 0 || finding.CVSS[0].Score == nil || *finding.CVSS[0].Score != 0 || finding.CVSS[1].Source != "two" || finding.CVSS[1].SourceType != "Secondary" || finding.CVSS[1].Published != "2026-01-01T00:00:00Z" {
		t.Fatal("NVD provenance was lost or changed published values")
	}
	// Do not reconstruct an issuer from the merged finding's Sources field.
	legacy := model.Finding{ID: finding.ID, AssetID: finding.AssetID, Score: 10, Sources: []string{"Legacy"}}
	merged := Merge([]model.Finding{legacy, finding, finding})
	if len(merged) != 1 || len(merged[0].CVSS) != 3 || merged[0].Score != 10 {
		t.Fatal("merge lost provenance or altered legacy ranking")
	}
}

func TestOSVProvenanceKeepsVectorOnlyAndMatchingPackageScope(t *testing.T) {
	var record osvdb.Record
	if err := json.Unmarshal([]byte(`{"id":"GHSA-aaaa-bbbb-cccc","published":"2026-01-01T00:00:00Z","modified":"2026-01-02T00:00:00Z","severity":[{"type":"CVSS_V3","source":"CNA","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"name":"demo","ecosystem":"npm"},"severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}]},{"package":{"name":"different","ecosystem":"npm"},"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}]}]}`), &record); err != nil {
		t.Fatal(err)
	}
	f := OSVFinding(record, model.Asset{Name: "demo", Ecosystem: "npm"})
	if len(f.CVSS) != 2 || f.CVSS[0].Score != nil || f.CVSS[0].Source != "CNA" || f.CVSS[1].Scope != "npm:demo" || f.Score != 0 {
		t.Fatal("OSV vector-only or package-specific provenance lost")
	}
}

func TestCVEProvenanceSurvivesAPIAndLocalCacheWithoutInventingLegacyData(t *testing.T) {
	calls := 0
	c := cachedClient(t, func(*http.Request) (*http.Response, error) { calls++; return response(200, provenanceCVE), nil })
	settings := model.Defaults().Settings
	_, _, items, err := c.CVEDetails(context.Background(), "CVE-2026-0001", settings)
	if err != nil || len(items) != 2 || items[0].Source != "example-CNA" || items[1].SourceType != "ADP" || items[0].Scenario != "authenticated deployment" || items[0].SourceModified != "2026-01-02T00:00:00Z" {
		t.Fatal("CVE source assessments lost", err)
	}
	_, _, again, err := c.CVEDetails(context.Background(), "CVE-2026-0001", settings)
	if err != nil || len(again) != 2 || calls != 1 {
		t.Fatal("cached CVE provenance lost", err)
	}
	local := enableLocalCVE(t, c)
	record, err := cvedb.Parse([]byte(provenanceCVE))
	if err != nil {
		t.Fatal(err)
	}
	record.CheckedAt = time.Now().UTC()
	if err := local.Put(record); err != nil {
		t.Fatal(err)
	}
	_, _, again, err = c.CVEDetails(context.Background(), record.ID, settings)
	if err != nil || len(again) != 2 || calls != 1 {
		t.Fatal("local CVE provenance lost", err)
	}
	legacy := record
	legacy.CVSS = nil
	legacy.ID = "CVE-2026-0002"
	if err := local.Put(legacy); err != nil {
		t.Fatal(err)
	}
	_, _, again, err = c.CVEDetails(context.Background(), legacy.ID, settings)
	if err != nil || len(again) != 0 || calls != 1 {
		t.Fatal("legacy record invented or fetched provenance", err)
	}
	if len(cvss.Merge(items, items)) != 2 {
		t.Fatal("replayed CVE metadata duplicated assessments")
	}
}

package scanner

import "testing"

func TestScannerCVSSProvenancePreservesPublishedFields(t *testing.T) {
	for _, tc := range []struct {
		name, body      string
		count           int
		score           float64
		source, version string
	}{
		{"npm", `{"vulnerabilities":{"demo":{"via":[{"source":123,"title":"Example","severity":"high","cvss":{"score":0,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}}]}}}`, 1, 0, "", "3.1"},
		{"trivy", `{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"demo","Severity":"HIGH","PublishedDate":"2026-01-01T00:00:00Z","LastModifiedDate":"2026-01-02T00:00:00Z","CVSS":{"nvd":{"V3Score":7.5,"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},"vendor":{"V2Score":0}}}]}]}`, 2, 7.5, "nvd", "3.1"},
		{"snyk", `{"ok":false,"vulnerabilities":[{"id":"SNYK-DEMO","packageName":"demo","severity":"high","cvssScore":9.8,"CVSSv3":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","publicationTime":"2026-01-01T00:00:00Z","cvssDetails":[{"assigner":"CNA","cvssV3BaseScore":7.5,"cvssV3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}]}`, 2, 9.8, "", "3.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := Parse(tc.name, []byte(tc.body))
			if err != nil || len(findings) != 1 {
				t.Fatal("scanner parse failed", err)
			}
			items := findings[0].CVSS
			if len(items) != tc.count || items[0].Score == nil || *items[0].Score != tc.score || items[0].Source != tc.source || items[0].Version != tc.version {
				t.Fatal("reported scanner CVSS fields lost")
			}
			if findings[0].Severity != "HIGH" || findings[0].Score != 0 {
				t.Fatal("CVSS enrichment changed scanner severity or legacy score")
			}
		})
	}
}

func TestGoVulncheckKeepsVectorOnlyProvenanceAndOtherScannersDoNotInventIt(t *testing.T) {
	body := `{"osv":{"id":"GO-2026-0001","aliases":["CVE-2026-0001"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}}
{"finding":{"osv":"GO-2026-0001","trace":[{"module":"example.com/demo","version":"v1.0.0"}]}}`
	findings, err := Parse("govulncheck", []byte(body))
	if err != nil || len(findings) != 1 || len(findings[0].CVSS) != 1 || findings[0].CVSS[0].Score != nil || findings[0].CVSS[0].Advisory != "GO-2026-0001" {
		t.Fatal("Go vector provenance lost or recalculated", err)
	}
	for name, body := range map[string]string{
		"composer":  `{"advisories":{"demo/pkg":[{"advisoryId":"PKSA-example","severity":"high","title":"Example"}]}}`,
		"pip-audit": `[{"name":"demo","version":"1.0","vulns":[{"id":"PYSEC-2026-1"}]}]`,
	} {
		findings, err := Parse(name, []byte(body))
		if err != nil || len(findings) != 1 || len(findings[0].CVSS) != 0 {
			t.Fatal("invented missing scanner provenance", name, err)
		}
	}
}

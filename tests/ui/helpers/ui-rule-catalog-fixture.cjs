// Synthetic metadata for UI tests; Go catalog tests validate the production
// registry, historical coverage, message keys, and referenced regression tests.
const entries = [
  ['authentication_failures',1,'attack_attempt','HIGH'],
  ['iam_privilege_escalation',1,'attack_attempt','HIGH'],
  ['port_scan',3,'attack_attempt','HIGH'],
  ['port_scan',1,'attack_attempt','HIGH',false],
  ['egress_volume_anomaly',3,'anomaly','HIGH'],
  ['secret',1,'secret_exposure','HIGH'],
  ['public_iam',1,'misconfiguration','CRITICAL'],
  ['deployment_vulnerability',1,'vulnerability','SOURCE'],
  ['public_ip_exposure',1,'exposure','LOW'],
  ['kubernetes_exec',1,'administrative_activity','MEDIUM'],
];
const catalog = {version:'catalog-1',rules:entries.map(([id,version,category,severity,current=true])=>({
  id,version,category,severity,current,
  evidence_key:'infraRuleEvidence_'+id+(id==='port_scan' && version===1?'_v1':''),
  rationale_key:'infraRuleRationale_'+id,
  remediation_key:'infraRuleRemediation_'+id,
  tests:['catalog_test.go#TestRuleCatalogCoversDetectorsVersionsLocalesAndRealTests'],
}))};
function seedCatalog(run) {run(`infrastructureState.rule_catalog=${JSON.stringify(catalog)}`);}
module.exports={catalog,seedCatalog};

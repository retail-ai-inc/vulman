import { $, esc, icon } from '../shared/dom.js';
import { t } from '../shared/i18n.js';
import { showDialog } from '../shared/view.js';

const infrastructureTrafficDefaults = {
  beacon:{enabled:true,connections:6,window_seconds:600,min_interval_seconds:10,jitter_percent:20},
  volume:{enabled:true,window_seconds:300,min_mib:100,multiplier:4,baseline_windows:3},
};

function infrastructureRuleToggle(name,key,enabled,shortKey=key,value) {
  return `<label class="check-row infra-rule-toggle" title="${esc(t(key))}"><span>${esc(t(shortKey))}</span><input type="checkbox" name="${esc(name)}" ${value===undefined?'':`value="${esc(value)}" `}${enabled?'checked':''} role="switch" aria-label="${esc(t(key))}"></label>`;
}

function infrastructureRuleHeader(group,key) {
  return `<div class="infra-rule-group-head"><h3>${esc(t(key))}</h3><button type="button" class="button scanner-more-info small" data-action="infra-rule-help" data-rule-group="${group}">${icon('info')}${esc(t('scannerMoreInfo'))}</button></div>`;
}

function infrastructureAnalysisSettingsHTML(project) {
  const sources=project.sources||['audit','application'];
  const switches=['audit','application','vpc_flow','firewall'].map(source=>infrastructureRuleToggle('sources','infraSource_'+source,sources.includes(source),'infraSource_'+source,source)).join('');
  return `<section class="infra-rule-group infra-analysis-settings">${infrastructureRuleHeader('analysis','infraAnalysisSettings')}<div class="infra-analysis-grid"><label class="infra-analysis-lookback"><span>${esc(t('infraLookback'))}</span><select name="lookback_days">${[1,3,7,30].map(days=>`<option value="${days}" ${days===Number(project.lookback_days||3)?'selected':''}>${days} ${esc(t('infraDays'))}</option>`).join('')}</select></label><fieldset class="infra-log-sources"><legend>${esc(t('infraLogSources'))}</legend><div class="infra-rule-toggle-grid">${switches}</div></fieldset></div></section>`;
}

function infrastructureRuleHelpHTML(group) {
  const sections={
    analysis:[['infraAnalysisSettings','infraNetworkSourceHint']],
    window:[['infraWindowRules','infraWindowSettingsHint']],
    kubernetes:[['infraRule_kubernetes_rbac','infraRBACCoverage'],['infraRule_kubernetes_exec','infraExecCoverage'],['infraRuleRuntimeTitle','infraRuntimeCoverage']],
    exposure:[['infraExposureSettings','infraExposureCoverage']],
    traffic:[['infraTrafficSettings','infraTrafficCoverage']],
  };
  if(!sections[group])return '';
  return sections[group].map(([title,body])=>`<h3>${esc(t(title))}</h3><p>${esc(t(body))}</p>`).join('')+`<p class="form-note">${esc(t('infraRuleEditsHint'))}</p>`;
}

function openInfrastructureRuleHelp(group) {
  const html=infrastructureRuleHelpHTML(group);if(!html)return;
  $('#database-info-title').textContent=t('infraRuleHelpTitle');
  $('#database-info-body').innerHTML=html;
  showDialog($('#database-info-dialog'));
}

function infrastructureKubernetesRulesHTML(project) {
  return `<section class="infra-rule-group">${infrastructureRuleHeader('kubernetes','infraRBACSettings')}<input type="hidden" name="rbac_present" value="1"><input type="hidden" name="exec_present" value="1"><div class="infra-rule-toggle-grid">${infrastructureRuleToggle('kubernetes_rbac','infraRule_kubernetes_rbac',project.kubernetes_rbac!==false,'infraRuleShortRBAC')}${infrastructureRuleToggle('kubernetes_exec','infraRule_kubernetes_exec',project.kubernetes_exec!==false,'infraRuleShortExec')}${infrastructureRuntimeRulesHTML(project)}</div></section>`;
}

function revealInfrastructureSetting(event) {
  let parent=event.target.parentElement;
  while(parent&&parent!==event.currentTarget){if(parent.tagName==='DETAILS')parent.open=true;parent=parent.parentElement;}
}

function infrastructureTrafficRulesHTML(project) {
  const fields={beacon:[['connections','infraBeaconConnections',4,32],['window_seconds','infraWindowSeconds',60,3600],['min_interval_seconds','infraBeaconInterval',5,300],['jitter_percent','infraBeaconJitter',0,50]],volume:[['window_seconds','infraWindowSeconds',60,3600],['min_mib','infraTrafficMinMiB',1,1048576],['multiplier','infraTrafficMultiplier',2,20],['baseline_windows','infraTrafficBaseline',2,12]]};
  return `<section class="infra-rule-group">${infrastructureRuleHeader('traffic','infraTrafficSettings')}<input type="hidden" name="traffic_present" value="1"><div class="infra-rule-config-list">${Object.entries(fields).map(([rule,items])=>{
    const values={...infrastructureTrafficDefaults[rule],...project.traffic_rules?.[rule]};
    return `<div class="infra-rule-config">${infrastructureRuleToggle('traffic_'+rule+'_enabled',rule==='beacon'?'infraRule_potential_c2_beaconing':'infraRule_egress_volume_anomaly',values.enabled,rule==='beacon'?'infraRuleShortBeacon':'infraRuleShortVolume')}<details class="infra-rule-thresholds"><summary>${esc(t('infraTrafficThresholds'))}${icon('chevron')}</summary><div class="form-grid">${items.map(([field,label,min,max])=>`<label><span>${esc(t(label))}</span><input type="number" name="traffic_${rule}_${field}" min="${min}" max="${max}" step="1" value="${esc(values[field])}" required></label>`).join('')}</div></details></div>`;
  }).join('')}</div></section>`;
}

function infrastructureTrafficInput(data) {
  if (data.get('traffic_present') !== '1') return undefined;
  return Object.fromEntries(Object.entries(infrastructureTrafficDefaults).map(([rule,defaults])=>[rule,Object.fromEntries(Object.entries(defaults).map(([field,value])=>[field,field === 'enabled' ? data.get('traffic_' + rule + '_' + field) === 'on' : Number(data.get('traffic_' + rule + '_' + field) ?? value)]))]));
}

function infrastructureExposureRulesHTML(project) {
  const settings={public_ip:true,open_port:true,missing_tls:true,...project.exposure_rules};
  const labels={public_ip:'infraRuleShortIP',open_port:'infraRuleShortPort',missing_tls:'infraRuleShortTLS'};
  return `<section class="infra-rule-group">${infrastructureRuleHeader('exposure','infraExposureSettings')}<input type="hidden" name="exposure_present" value="1"><div class="infra-rule-toggle-grid">${Object.keys(labels).map(id=>infrastructureRuleToggle('exposure_'+id,'infraExposureRule_'+id,settings[id],labels[id])).join('')}</div></section>`;
}

function infrastructureRuntimeRulesHTML(project) {
  const settings={namespace_entry:true,token_read:true,defense_evasion:true,...project.kubernetes_runtime};
  const labels={namespace_entry:'infraRuleShortNamespace',token_read:'infraRuleShortToken',defense_evasion:'infraRuleShortDefense'};
  return `<input type="hidden" name="runtime_present" value="1">${Object.keys(labels).map(id=>infrastructureRuleToggle('runtime_'+id,'infraRule_kubernetes_runtime_'+id,settings[id],labels[id])).join('')}`;
}

const infrastructureWindowRuleDefaults = {
  authentication_failures:{enabled:true,threshold:10,window_seconds:60},
  authorization_denials:{enabled:true,threshold:20,window_seconds:60},
  policy_denials:{enabled:true,threshold:5,window_seconds:60},
  port_scan:{enabled:true,threshold:20,window_seconds:60},
};

function infrastructureWindowRulesHTML(project) {
  const rows = Object.entries(infrastructureWindowRuleDefaults).map(([id, defaults]) => {
    const rule = {...defaults,...project.window_rules?.[id]}, prefix = 'window_' + id + '_';
    const field = (name,key,max) => `<label><span>${esc(t(key))}</span><input type="number" name="${prefix + name}" value="${esc(rule[name])}" min="${id === 'port_scan' && name === 'threshold' ? 2 : 1}" max="${max}" step="1" required ${rule.enabled ? '' : 'disabled'}></label>`;
    return `<div class="infra-window-rule infra-rule-config" data-window-rule="${id}">${infrastructureRuleToggle(prefix+'enabled','infraRule_'+id,rule.enabled)}<details class="infra-rule-thresholds"><summary>${esc(t('infraTrafficThresholds'))}${icon('chevron')}</summary><div class="form-grid infra-window-threshold-fields">${field('threshold',id === 'port_scan' ? 'infraWindowDistinctPorts' : 'infraWindowThreshold',1000)}${field('window_seconds','infraWindowSeconds',3600)}</div></details></div>`;
  }).join('');
  return `<section class="infra-window-settings infra-rule-group">${infrastructureRuleHeader('window','infraWindowRules')}<input type="hidden" name="window_rules_present" value="1"><div class="infra-window-rule-list">${rows}</div></section>`;
}

function bindInfrastructureWindowRules(form) {
  form.querySelectorAll('[data-window-rule]').forEach(row => {
    const toggle = row.querySelector('input[type="checkbox"]');
    toggle.addEventListener('change', () => {
      row.querySelectorAll('input[type="number"]').forEach(input => {input.disabled = !toggle.checked;});
    });
  });
}

export { bindInfrastructureWindowRules, infrastructureAnalysisSettingsHTML, infrastructureExposureRulesHTML, infrastructureKubernetesRulesHTML, infrastructureTrafficInput, infrastructureTrafficRulesHTML, infrastructureWindowRuleDefaults, infrastructureWindowRulesHTML, openInfrastructureRuleHelp, revealInfrastructureSetting };

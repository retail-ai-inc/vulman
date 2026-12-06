// Receives only a normalized live map on stdin. Never writes graph data,
// screenshots, traces, credentials, raw responses, or browser error messages.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const {uiTestSource} = require('../helpers/ui-test-source.cjs');

let phase = 'input';
const report = {ok:false, phase, layouts:0, resourceDialogs:0, relatedLinks:0, groupedDialogs:0, helpDialogs:0, consoleErrors:0};

async function main() {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > 16 * 1024 * 1024) throw new Error('input bound');
    chunks.push(chunk);
  }
  const input = Buffer.concat(chunks);
  const view = JSON.parse(input.toString());
  input.fill(0);
  chunks.forEach(chunk => chunk.fill(0));
  assert.equal(view.schema, 1);
  assert.ok(view.nodes.length > 0 && view.nodes.length <= 2000 && view.edges.length <= 5000);

  phase = 'browser';
  const {chromium} = require(process.env.VULMAN_PLAYWRIGHT_MODULE || 'playwright');
  const browser = await chromium.launch({headless:true, executablePath:process.env.VULMAN_CHROME_PATH || undefined,
    args:['--disable-background-networking','--disable-component-update','--disable-sync']});
  try {
    const context = await browser.newContext({acceptDownloads:false, serviceWorkers:'block'});
    await context.route('**/*', route => route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    page.on('pageerror', () => report.consoleErrors++);
    page.on('console', message => { if (message.type() === 'error') report.consoleErrors++; });
    const root = path.join(__dirname, '../../..');
    const source = uiTestSource(path.join(root,'cmd/vulman/ui/app.js'));
    const locales = Object.fromEntries(['en','ja'].map(language => [language, JSON.parse(fs.readFileSync(path.join(root,'cmd/vulman/locales',language+'.json'),'utf8'))]));
    await page.goto('about:blank#infrastructure/live/map');
    await page.setContent(fs.readFileSync(path.join(root,'cmd/vulman/ui/index.html'),'utf8').replace('<script type="module" src="/app.js"></script>','').replace('<link rel="stylesheet" href="/style.css">',''));
    await page.addStyleTag({content:fs.readFileSync(path.join(root,'cmd/vulman/ui/style.css'),'utf8')});
    await page.evaluate(({view,locales}) => {
      window.liveMap = view;
      window.liveLocales = locales;
      window.Call = {ByName:async(name,id) => {
        if (name !== 'main.Desktop.NetworkMap' || id !== 'live') throw new Error('unexpected bridge operation');
        return structuredClone(liveMap);
      }};
    }, {view,locales});
    await page.addScriptTag({content:source});
    const kinds = [...new Set(view.nodes.map(node => node.kind))].sort();

    for (const language of ['en','ja']) for (const width of [1400,540,360]) {
      phase = 'layout';
      await page.setViewportSize({width,height:900});
      await page.evaluate(language => {
        lang = language; localizations = liveLocales;
        state = {data_directory:'/isolated-live-test',settings:{language},projects:[]};
        infrastructureWorkspace = '/isolated-live-test'; infrastructureLoaded = true; infrastructureSelected = 'live';
        infrastructureState = {projects:[{id:'live',name:'Read-only GCP map',description:'',network_map:liveMap.summary}],findings:[],version:'live-test'};
        networkMapCache = null; renderInfrastructure();
      }, language);
      await page.locator('.map-node').first().waitFor();
      assert.equal(await page.locator('.infra-inventory-tabs [aria-current="page"]').count(),1);
      assert.ok(await page.locator('body').evaluate(el => el.scrollWidth <= el.clientWidth + 1));
      assert.equal(await page.locator('#network-map-header').evaluate(el => el.innerText.includes(liveMap.summary.nodes.toLocaleString(document.documentElement.lang))),true);
      const buttons = await page.locator('#network-map-header .button').evaluateAll(elements => elements.map(el => {const r=el.getBoundingClientRect();return {x:r.x,y:r.y,right:r.right,height:r.height};}));
      for (let i=1;i<buttons.length;i++) if (Math.abs(buttons[i].y-buttons[i-1].y)<2) assert.ok(buttons[i].x-buttons[i-1].right>=7);
      assert.ok(buttons.every(button => button.height>=31));
      await page.locator('#map-grouped').uncheck();

      for (const kind of kinds) {
        phase = 'resource_dialog';
        await page.locator('#map-kind').selectOption(kind);
        const selected = await page.evaluate(() => networkMapDisplay(liveMap).nodes[0].id);
        await page.locator('.map-node').first().click();
        const dialog = page.locator('#network-map-dialog');
        await dialog.waitFor({state:'visible'});
        const actual = await page.evaluate(id => {
          const node = liveMap.nodes.find(node => node.id===id), body = document.querySelector('#network-map-dialog-body');
          const related = liveMap.edges.filter(edge => edge.from===id || edge.to===id);
          return {title:document.querySelector('#network-map-dialog-title').textContent===node.name,
            identity:body.textContent.includes(node.resource||node.ip||''), count:related.length,
            note:body.textContent.includes(t('networkMapNodeHint')), language:document.documentElement.lang===lang};
        }, selected);
        assert.ok(actual.title && actual.identity && actual.note && actual.language);
        assert.equal(await dialog.locator('.map-detail-section').count(),2);
        assert.ok(await dialog.evaluate(el => {const r=el.getBoundingClientRect();return r.width<=innerWidth && r.height<=innerHeight;}));
        assert.equal(await page.locator('body').evaluate(el => getComputedStyle(el).overflow),'hidden');
        if (actual.count) {
          phase = 'related_links';
          await dialog.locator('.map-detail-section').nth(1).locator('summary').first().click();
          await dialog.locator('.map-detail-section').nth(1).locator('.map-detail-item').first().locator('summary').click();
          assert.ok(await page.evaluate(id => {
            const edge=liveMap.edges.find(edge=>edge.from===id||edge.to===id), text=document.querySelector('#network-map-dialog-body').textContent;
            const from=liveMap.nodes.find(node=>node.id===edge.from), to=liveMap.nodes.find(node=>node.id===edge.to);
            return text.includes(from.name) && text.includes(to.name) && text.includes(t('mapEvidence_'+edge.kind)) &&
              text.includes(t('mapRole_'+(edge.role||'unknown'))) && (!edge.bytes_known||text.includes(t('networkMapReportedBytes')));
          }, selected));
          report.relatedLinks++;
        }
        assert.ok(await dialog.locator('.dialog-body').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
        await dialog.locator('.dialog-footer .close-dialog').click();
        assert.notEqual(await page.locator('body').evaluate(el=>getComputedStyle(el).overflow),'hidden');
        report.resourceDialogs++;
      }

      phase = 'grouped_dialog';
      await page.locator('#map-kind').selectOption('endpoint');
      await page.locator('#map-grouped').check();
      const groupIndex = await page.evaluate(() => {
        const nodes=networkMapDisplay(liveMap).nodes;
        return nodes.reduce((selected,node,index)=>node.count>nodes[selected].count?index:selected,0);
      });
      await page.locator(`[data-map-node="${groupIndex}"]`).click();
      const dialog = page.locator('#network-map-dialog'), body = dialog.locator('.dialog-body');
      const groupSize = await page.evaluate(index=>networkMapDisplay(liveMap).nodes[index].count,groupIndex);
      assert.ok(groupSize>5);
      assert.equal(await dialog.locator('.map-detail-section').first().getAttribute('open'),null);
      await dialog.locator('.map-detail-section').first().locator('summary').first().click();
      assert.equal(await dialog.locator('.map-detail-section').first().locator('.map-detail-item').count(),Math.min(groupSize,100));
      await dialog.locator('.map-detail-item').first().locator('summary').click();
      await verifyScroll(page,body);
      await page.keyboard.press('Escape');
      assert.equal(await dialog.isVisible(),false);
      report.groupedDialogs++;

      phase = 'help_dialog';
      await page.locator('[data-action=infra-map-info]').click();
      assert.equal(await dialog.locator('.map-help-section').count(),5);
      assert.equal(await dialog.locator('.map-help-section[open]').count(),1);
      for (let index=1;index<5;index++) await dialog.locator('.map-help-section').nth(index).locator('summary').click();
      assert.ok(await body.evaluate(el=>el.textContent.includes('cloudasset.assets.listResource')));
      assert.ok(await page.evaluate(()=>document.querySelector('#network-map-dialog-body').textContent.includes(t('networkMapHelpPrivacy'))));
      await verifyScroll(page,body);
      await dialog.locator('.dialog-header .close-dialog').click();
      assert.notEqual(await page.locator('body').evaluate(el=>getComputedStyle(el).overflow),'hidden');
      report.helpDialogs++;
      report.layouts++;
    }
    assert.equal(report.consoleErrors,0);
    report.ok=true; report.phase='complete';
    report.nodes=view.nodes.length; report.links=view.edges.length; report.resourceKinds=kinds.length;
  } finally { await browser.close(); }
}

async function verifyScroll(page,body) {
  const state=await body.evaluate(el=>({max:el.scrollHeight-el.clientHeight,contained:getComputedStyle(el).overscrollBehaviorY==='contain',fits:el.scrollWidth<=el.clientWidth+1}));
  assert.ok(state.max>0 && state.contained && state.fits);
  const background=await page.evaluate(()=>window.scrollY);
  await body.hover(); await page.mouse.wheel(0,1200); await page.waitForTimeout(80);
  assert.ok(await body.evaluate(el=>el.scrollTop)>0);
  assert.equal(await page.evaluate(()=>window.scrollY),background);
}

main().then(()=>process.stdout.write(JSON.stringify(report)+'\n')).catch(()=>{
  // Never serialize assertion values, DOM text, provider errors or stacks.
  report.phase=phase; process.stdout.write(JSON.stringify(report)+'\n'); process.exitCode=1;
});

// Only invoked by the disposable Python browser harness.
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { preview } from 'vite'

const target='http://127.0.0.1:'+Number(process.argv[2])
const vite=await preview({preview:{host:'127.0.0.1',port:0,proxy:{'/api':{target}}}})
const origin='http://127.0.0.1:'+vite.httpServer.address().port
let browser
try{
  browser=await chromium.launch({channel:process.env.GUARDCREW_BROWSER||'chrome',headless:true})
  const page=await browser.newPage({viewport:{width:1440,height:900}})
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(10000)
  await page.goto(origin)
  for(const [id,score] of [['evt-00122',50],['evt-00218',85]]){
    const row=page.locator('.alerts tbody tr').filter({hasText:id})
    assert.equal(await row.locator('.points').innerText(),String(score))
    await row.locator('.identity button').click()
    await page.getByText('Combined Risk Score').waitFor()
    assert.equal(await page.locator('.score strong').innerText(),String(score))
    const result=page.waitForResponse(r=>r.url()===origin+'/api/investigate')
    await row.locator('.investigate').click()
    const report=await (await result).json()
    assert.equal(report.score,score)
    assert.deepEqual(report.actions_taken,[])
    await page.getByText('Offline',{exact:true}).waitFor()
    assert.equal(await page.locator('.finding').count(),report.findings.length)
    for(const [i,f] of report.findings.entries()){
      const text=await page.locator('.finding').nth(i).innerText()
      assert.ok(text.includes(f.agent))
      assert.ok(text.includes(String(f.points)+' points'))
      for(const event of f.event_ids)assert.ok(text.includes(event))
    }
    assert.ok(await page.locator('.signal-check').count()>=4)
    await row.locator('[aria-label=Reviewed]').waitFor()
    const reopened=await page.request.get(origin+'/api/reports/'+report.report_id)
    assert.deepEqual(await reopened.json(),report)
  }
  await page.setViewportSize({width:375,height:812})
  await page.getByRole('dialog').waitFor()
  await page.getByRole('button',{name:'Evidence timeline'}).click()
  assert.ok(await page.locator('.detail-body').evaluate(el=>el.scrollWidth<=el.clientWidth))
  assert.deepEqual(errors,[])
  console.log('PASS combined scores, signed contributions, specialist evidence IDs, saved reports and mobile timeline')
}finally{
  await browser?.close()
  await vite.close()
}

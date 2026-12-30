// Runs against the disposable Windows snapshot prepared by browser_check.py.
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'
import { preview } from 'vite'

const target='http://127.0.0.1:'+Number(process.argv[2])
const vite=await preview({preview:{host:'127.0.0.1',port:0,proxy:{'/api':{target}}}})
let browser
try{
  browser=await chromium.launch({channel:process.env.GUARDCREW_BROWSER||'chrome',headless:true})
  const page=await browser.newPage({viewport:{width:1440,height:900}})
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(10000)
  await page.goto('http://127.0.0.1:'+vite.httpServer.address().port)
  await page.getByText('Read-only preview',{exact:false}).waitFor()
  assert.equal(await page.locator('.score strong').innerText(),'25')
  assert.ok(await page.locator('.score .risk.MEDIUM').isVisible())
  await page.getByText('Insufficient history',{exact:true}).waitFor()
  assert.equal(await page.locator('.nodes button').count(),6)
  assert.equal(await page.getByText(/Human Approvals|Simulation mode|TestAccount|192\.0\.2\.19/i).count(),0)
  await page.locator('.alerts .investigate').first().click()
  await page.getByText('Offline',{exact:true}).waitFor()
  assert.equal(await page.locator('.decision').count(),0)
  await page.getByRole('button',{name:'Evidence timeline'}).click()
  assert.equal(await page.locator('.timeline li').count(),6)
  await page.setViewportSize({width:375,height:812})
  await page.getByRole('dialog').waitFor()
  await page.getByLabel('Close panel').click()
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  assert.deepEqual(errors,[])
  console.log('PASS local Windows snapshot, read-only controls, evidence and mobile layout')
}finally{
  await browser?.close()
  await vite.close()
}

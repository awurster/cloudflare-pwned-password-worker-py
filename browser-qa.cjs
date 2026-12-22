const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const {spawn}=require('node:child_process');
(async()=>{
 const server=spawn('python3',['-m','http.server','8791','--bind','127.0.0.1','--directory','public'],{stdio:'ignore'});
 let browser;
 try {
  browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined,headless:true,args:['--no-sandbox']});
  const page=await browser.newPage({viewport:{width:1440,height:900},colorScheme:'dark'});
  const external=[],errors=[];
  page.on('pageerror',err=>errors.push(err.message));
  page.on('request',req=>{if(!req.url().startsWith('http://127.0.0.1:8791'))external.push(req.url())});
  await page.route('https://api.pwnedpasswords.com/**',r=>r.fulfill({status:200,headers:{'access-control-allow-origin':'*'},body:'1E4C9B93F3F0682250B6CF8331B7EE68FD8:123\r\n'}));
  await page.goto('http://127.0.0.1:8791/');
  await page.getByRole('button',{name:'Try offline demo'}).click();
  await page.getByText('42 occurrences').waitFor();
  assert.equal(external.length,0);
  await page.getByRole('switch').click();
  assert.equal(await page.getByRole('switch').getAttribute('aria-checked'),'false');
  await page.reload();
  assert.equal(await page.getByRole('switch').getAttribute('aria-checked'),'false');
  await page.locator('#candidate').fill('password');
  await page.getByRole('button',{name:'Check exposure'}).click();
  await page.getByText('123 occurrences').waitFor();
  assert.equal(await page.locator('#candidate').inputValue(),'');
  assert.deepEqual(external,['https://api.pwnedpasswords.com/range/5BAA6']);
  await page.getByRole('button',{name:'Clear'}).click();
  await page.getByText('Ready to check').waitFor();
  await page.unroute('https://api.pwnedpasswords.com/**');
  await page.route('https://api.pwnedpasswords.com/**',r=>r.fulfill({status:503,headers:{'access-control-allow-origin':'*'},body:'unavailable'}));
  await page.locator('#candidate').fill('fictional');
  await page.getByRole('button',{name:'Check exposure'}).click();
  await page.getByText('Lookup unavailable').waitFor();
  assert.equal(await page.locator('#candidate').inputValue(),'');
  const storage=await page.evaluate(()=>({local:Object.keys(localStorage),session:Object.keys(sessionStorage)}));
  assert.deepEqual(storage,{local:['password-exposure-theme'],session:[]});
  for(const width of [320,390,768,1440]){
   await page.setViewportSize({width,height:900});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  }
  assert.deepEqual(errors,[]);
  await page.getByRole('button',{name:'Try offline demo'}).click();
  await page.getByText('42 occurrences').waitFor();
  await page.screenshot({path:'/tmp/password-exposure-desktop.png',fullPage:true});
  await page.setViewportSize({width:390,height:844});await page.getByRole('switch').click();
  await page.screenshot({path:'/tmp/password-exposure-mobile.png',fullPage:true});
  console.log('Browser smoke: offline demo, mocked live lookup and failure, reset, theme persistence, no overflow (320/390/768/1440), no page errors, only theme storage.');
 } finally { await browser?.close();server.kill(); }
})().catch(err=>{console.error(err);process.exitCode=1});

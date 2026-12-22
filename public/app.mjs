import {hashCandidate, checkHash, demoCount} from './core.mjs';
const $ = id => document.getElementById(id);
const input = $('candidate'), check = $('check'), demo = $('demo'), reset = $('reset');
let generation = 0, controller;
function result(state, label, detail, value='') {
  $('result').dataset.state = state;
  $('result-label').textContent = label;
  $('result-value').textContent = value;
  $('result-value').hidden = !value;
  $('result-detail').textContent = detail;
}
function clear() {
  generation++;
  controller?.abort();
  controller = undefined;
  input.value = '';
  check.disabled = !globalThis.crypto?.subtle;
  demo.disabled = !globalThis.crypto?.subtle;
  result('idle','Ready to check','Try the fictional example to see how a result works.');
}
function display(count, fictional=false) {
  const prefix = fictional ? 'Demo · ' : '';
  if (count > 0) result('exposed',prefix+'Found in breach data',fictional?'Fictional count from a local test fixture; no network request.':'Never reuse an exposed password. Replace it wherever it has been used.',new Intl.NumberFormat().format(count)+' occurrences');
  else result('none','No match in breach data','This is not proof of safety. Use unique, randomly generated passwords.');
}
function begin() {
  clear();
  check.disabled = demo.disabled = true;
  result('loading','Checking…','Matching the returned range locally.');
  return generation;
}
function finish(id) { if (id===generation) { check.disabled = demo.disabled = false; controller = undefined; } }
check.addEventListener('click', async () => {
  if (!input.value) { result('error','Enter a retired password','You can also try the offline demo.'); input.focus(); return; }
  let candidate = input.value;
  const id = begin();
  controller = new AbortController();
  const signal = controller.signal;
  const timeout = setTimeout(()=> { if(id===generation) controller?.abort(); },12000);
  try {
    const hash = await hashCandidate(candidate);
    candidate = '';
    if (id !== generation) return;
    const count = await checkHash(hash,{signal});
    if (id===generation) display(count);
  } catch {
    if (id===generation) result('error','Lookup unavailable','No conclusion can be drawn. Try again later or try the offline demo.');
  } finally { candidate=''; clearTimeout(timeout); finish(id); }
});
demo.addEventListener('click', async () => {
  const id = begin();
  try { const count=await demoCount(); if(id===generation) display(count,true); }
  catch { if(id===generation) result('error','Demo unavailable','Use a current browser on HTTPS or localhost.'); }
  finally { finish(id); }
});
input.addEventListener('keydown', e => { if(e.key==='Enter' && !check.disabled) { e.preventDefault(); check.click(); } });
reset.addEventListener('click',()=> { clear(); input.focus(); });
window.addEventListener('pagehide',clear);
if (globalThis.crypto?.subtle) { input.disabled=check.disabled=demo.disabled=reset.disabled=false; }
else result('error','Secure context required','Open this page over HTTPS or localhost with a modern browser.');

function prefill(v){ document.getElementById('domain').value = v; }

async function checkSite(){
  const d = document.getElementById('domain').value.trim();
  if(!d){ alert('Enter a domain'); return; }

  const url = `/api/check?domain=${encodeURIComponent(d)}`;
  const t0 = performance.now();
  let res, txt;

  try{
    res = await fetch(url, {cache:'no-cache'});
    txt = await res.text();
  }catch(e){
    document.getElementById('meta').textContent = 'Network error';
    document.getElementById('out').innerHTML = `<pre>${String(e)}</pre>`;
    return;
  }

  const dt = Math.round(performance.now() - t0);
  document.getElementById('meta').textContent = `${res.status} ${res.statusText} • ${dt} ms`;

  try{
    const obj = JSON.parse(txt);
    render(obj);
  }catch(e){
    document.getElementById('out').innerHTML = `<pre>${txt}</pre>`;
  }
}

function render(obj){
  const h = obj.health?.healthy ? '👍 Healthy' : '👎 Not healthy';
  const cls = obj.health?.healthy ? 'ok' : 'bad';
  document.getElementById('health').innerHTML = `<span class="${cls}">${h}</span>`;
  document.getElementById('out').innerHTML =
    `<pre>${escapeHtml(JSON.stringify(obj, null, 2))}</pre>`;
}

function escapeHtml(s){
  return s.replace(/[&<>"']/g, m => ({
    '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'
  }[m]));
}

/* экспорт для inline onclick в HTML */
window.checkSite = checkSite;
window.prefill = prefill;

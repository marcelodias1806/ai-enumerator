const $=s=>document.querySelector(s);
const esc=s=>String(s??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
const fmt=n=>new Intl.NumberFormat('pt-BR').format(n||0);
let allResults=[];

async function api(path,opts={}){
    const r=await fetch(path,{cache:'no-store',...opts});
    if(r.status===401){location.href='/login';throw new Error('login')}
    if(!r.ok)throw new Error(`${r.status} ${await r.text()}`);
    return r.json();
}
function card(l,v,n='',cls=''){
    return `<div class="card ${cls}"><div class="card-label">${esc(l)}</div><div class="card-value">${esc(v)}</div><div class="card-note">${esc(n)}</div></div>`;
}
function bars(el,rows,key){
    if(!rows.length){$(el).innerHTML='<div class="empty">No scan data</div>';return}
    const max=Math.max(...rows.map(x=>x.total),1);
    $(el).innerHTML=rows.map(x=>{
        const exp=x.reachable+x.partial;
        return `<div class="bar-row"><div class="bar-label">${esc(x[key])}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(1,exp/max*100)}%"></div></div><div class="bar-value">${exp}/${x.total}</div></div>`;
    }).join('');
}
function renderTable(){
    const q=$('#search').value.toLowerCase(),s=$('#status').value,c=$('#category').value;
    const rows=allResults.filter(r=>{
        const matchQ=!q||`${r.destination} ${r.vendor} ${r.proxy_vendor||''}`.toLowerCase().includes(q);
        const matchC=!c||r.category===c;
        let matchS=true;
        if(s==='ssl_inspected') matchS=Boolean(r.ssl_inspected);
        else if(s==='takeover_risk') matchS=Boolean(r.takeover_risk);
        else if(s) matchS=r.status===s;
        return matchQ && matchC && matchS;
    });
    $('#results').innerHTML=`<thead><tr><th>Destination</th><th>Vendor</th><th>Category</th><th>Status</th><th>DNS</th><th>TCP</th><th>TLS / Inspection</th><th>HTTP</th><th>Latency</th></tr></thead><tbody>`+rows.map(r=>{
        const tlsCell=r.ssl_inspected
            ? `<span class="badge model" title="Issuer: ${esc(r.tls_issuer||r.proxy_vendor||'Proxy CA')}">SSL Inspected${r.proxy_vendor?' ('+esc(r.proxy_vendor)+')':''}</span>`
            : (r.tls_ok?'OK':'—');
        const destBadges=[];
        if(r.takeover_risk) destBadges.push(`<span class="badge block" title="CNAME: ${esc(r.dns_cname)}">CNAME Risk</span>`);
        if(r.http_server && r.http_server.includes('(port:')) destBadges.push(`<span class="badge api">${esc(r.http_server)}</span>`);
        return `<tr>
            <td><strong>${esc(r.destination)}</strong> ${destBadges.join(' ')}</td>
            <td>${esc(r.vendor)}</td>
            <td><span class="badge">${esc(r.category)}</span></td>
            <td><span class="state ${esc(r.status)}">${esc(r.status)}</span></td>
            <td>${r.dns_ok?'OK':'—'}</td>
            <td>${r.tcp_ok?'OK':'—'}</td>
            <td>${tlsCell}</td>
            <td>${r.http_ok?esc(r.http_status):'—'}</td>
            <td>${r.latency_ms!==null?`${r.latency_ms} ms`:'—'}</td>
        </tr>`;
    }).join('')+'</tbody>';
}
async function load(){
    const ov=await api('/api/v1/exposure/overview');
    $('#cards').innerHTML=[
        card('Targets',fmt(ov.targets),'Catalog endpoints'),
        card('Reachable',fmt(ov.reachable),'HTTP response confirmed','accent'),
        card('Partial',fmt(ov.partial),'TCP/TLS transport reachable','warn'),
        card('Blocked',fmt(ov.blocked),'DNS works; TCP blocked','danger'),
        card('Failed',fmt(ov.failed),'DNS or transport error'),
        card('Last Scan',ov.last_scan?new Date(ov.last_scan).toLocaleString('pt-BR'):'Never','Live measurement')
    ].join('');
    if(!ov.scan_id){$('#results').innerHTML='<tbody><tr><td>No scan yet. Click Run Server Scan.</td></tr></tbody>';return}
    const[cats,vendors,res]=await Promise.all([
        api(`/api/v1/exposure/scans/${ov.scan_id}/categories`),
        api(`/api/v1/exposure/scans/${ov.scan_id}/vendors`),
        api(`/api/v1/exposure/scans/${ov.scan_id}/results`)
    ]);
    bars('#categories',cats,'category');
    bars('#vendors',vendors,'vendor');
    allResults=res;
    const categories=[...new Set(res.map(x=>x.category))].sort();
    $('#category').innerHTML='<option value="">All categories</option>'+categories.map(x=>`<option>${esc(x)}</option>`).join('');
    renderTable();
}
$('#runScan').onclick=async()=>{
    const b=$('#runScan');b.disabled=true;b.textContent='Scanning...';
    try{await api('/api/v1/exposure/scan/server',{method:'POST'});await load()}catch(e){alert(e.message)}finally{b.disabled=false;b.textContent='Run Server Scan'}
};
$('#refresh').onclick=async()=>{
    const btn=$('#refresh');
    btn.disabled=true;btn.textContent='Atualizando...';
    try{
        await load();
        btn.textContent='Atualizado!';
        setTimeout(()=>{btn.textContent='Atualizar';},900);
    }catch(e){alert(e.message);btn.textContent='Atualizar';}
    finally{btn.disabled=false;}
};$('#search').oninput=renderTable;$('#status').onchange=renderTable;$('#category').onchange=renderTable;
$('#simulate').onclick=async()=>{
    const data=await api('/api/v1/exposure/policy-simulation',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({category_actions:{model_registry:'block',model_cdn:'block',llm_runtime:'block',ai_api:'monitor',genai_web:'monitor',ai_coding:'monitor',enterprise_approved:'allow'}})});
    $('#policy').innerHTML=`<div class="cards"><div class="card danger"><div class="card-label">Would Block</div><div class="card-value">${fmt(data.summary.block)}</div></div><div class="card warn"><div class="card-label">Would Monitor</div><div class="card-value">${fmt(data.summary.monitor)}</div></div><div class="card accent"><div class="card-label">Would Allow</div><div class="card-value">${fmt(data.summary.allow)}</div></div></div>`;
};
load().catch(e=>alert(e.message));

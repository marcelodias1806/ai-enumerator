const $=s=>document.querySelector(s);
const esc=s=>String(s??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
const fmt=n=>new Intl.NumberFormat("pt-BR").format(n||0);
let comparisonCache={probes:[],matrix:[]};

async function api(path,opts={}){
    const r=await fetch(path,{cache:'no-store',...opts});
    if(r.status===401){location.href='/login';throw new Error('login')}
    if(!r.ok)throw new Error(`${r.status} ${await r.text()}`);
    return r.json();
}
function card(l,v,n=""){return `<div class="card"><div class="card-label">${esc(l)}</div><div class="card-value">${esc(v)}</div><div class="card-note">${esc(n)}</div></div>`}

async function loadProbes(){
    const probes=await api('/api/v1/probes');
    const activeProbes=probes.filter(p=>p.active);
    const listForSelect=activeProbes.length?activeProbes:probes;
    $('#probe').innerHTML=listForSelect.map(p=>`<option value="${p.id}">${esc(p.name)}${p.network_label?` — ${esc(p.network_label)}`:""}</option>`).join('');
    renderProbesTable(probes);
    return listForSelect;
}

function renderProbesTable(probes){
    const tbl=$('#probesManageTable');
    if(!tbl) return;
    if(!probes.length){
        tbl.innerHTML='<tbody><tr><td class="empty">Nenhuma sonda cadastrada.</td></tr></tbody>';
        return;
    }
    tbl.innerHTML='<thead><tr><th>Sonda</th><th>Tipo</th><th>Segmento de Rede</th><th>Última Comunicação</th><th>Status</th><th style="text-align:right;">Ações</th></tr></thead><tbody>'+
    probes.map(p=>{
        const statusBadge=p.active?'<span class="badge allow">ATIVA</span>':'<span class="badge">INATIVA</span>';
        const lastSeen=p.last_seen_at?new Date(p.last_seen_at+'Z').toLocaleString('pt-BR'):'Nunca executada';
        const delBtn=p.type==='server'?'':`<button onclick="deleteProbe(${p.id},'${esc(p.name)}')" style="margin-left:6px;color:#b4232c;">Remover</button>`;
        return `<tr>
            <td><strong>${esc(p.name)}</strong>${p.description?`<br><span style="font-size:11px;color:var(--muted);">${esc(p.description)}</span>`:''}</td>
            <td><span class="badge">${esc(p.type.toUpperCase())}</span></td>
            <td>${esc(p.network_label||'Padrão')}</td>
            <td style="font-size:11.5px;color:var(--muted);">${esc(lastSeen)}</td>
            <td>${statusBadge}</td>
            <td style="text-align:right;">
                <button onclick="toggleProbe(${p.id})">${p.active?'Desativar':'Ativar'}</button>${delBtn}
            </td>
        </tr>`;
    }).join('')+'</tbody>';
}

window.openProbeModal=function(){
    $('#probeName').value='';
    $('#probeSegment').value='';
    $('#probeDesc').value='';
    $('#probeFormBox').style.display='grid';
    $('#probeResultBox').style.display='none';
    $('#probeModal').style.display='flex';
};

window.closeProbeModal=function(){
    $('#probeModal').style.display='none';
};

window.submitNewProbe=async function(){
    const name=$('#probeName').value.trim();
    const network_label=$('#probeSegment').value.trim();
    const description=$('#probeDesc').value.trim();
    if(!name) return alert('Informe o nome da sonda.');
    const btn=$('#createProbeBtn');
    btn.disabled=true;btn.textContent='Gerando...';
    try{
        const res=await api('/api/v1/probes',{
            method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({name,network_label,description})
        });
        const cmd=`python scripts/ai_probe.py --server ${window.location.origin} --token ${res.token}`;
        $('#probeCmdText').textContent=cmd;
        $('#probeFormBox').style.display='none';
        $('#probeResultBox').style.display='block';
        await loadProbes();
    }catch(e){
        alert('Erro ao cadastrar sonda: '+e.message);
    }finally{
        btn.disabled=false;btn.textContent='Gerar Token & Cadastrar Sonda';
    }
};

window.copyProbeCmd=function(){
    const txt=$('#probeCmdText').textContent;
    if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(txt).then(()=>alert('Comando copiado para a área de transferência!'));
    }else{
        prompt('Copie o comando:', txt);
    }
};

window.toggleProbe=async function(id){
    try{
        await api(`/api/v1/probes/${id}/toggle`,{method:'PATCH'});
        await loadProbes();
        await renderComparison();
    }catch(e){
        alert('Erro ao alterar status da sonda: '+e.message);
    }
};

window.deleteProbe=async function(id,name){
    if(!confirm(`Remover a sonda "${name}" e seu histórico de medições?`)) return;
    try{
        await api(`/api/v1/probes/${id}`,{method:'DELETE'});
        const p=await loadProbes();
        if(p.length) await load();
    }catch(e){
        alert('Erro ao remover sonda: '+e.message);
    }
};

function renderHistory(rows){
    const el=$('#history');
    if(!rows.length){el.innerHTML='<div class="empty">Execute mais sondas para construir o histórico.</div>';return}
    const chrono=[...rows].reverse();
    el.innerHTML=chrono.map(r=>`<div class="trend-col" title="${esc(r.started_at)} — score ${r.score}"><div class="trend-bar" style="height:${Math.max(4,r.score)}%"></div></div>`).join('');
}

function renderChanges(data){
    const rows=data.changes||[];
    $('#changes').innerHTML=rows.length?rows.slice(0,20).map(r=>`<div class="change"><strong>${esc(r.destination)}</strong><br><span class="badge">${esc(r.category)}</span> ${esc(r.from_status||'novo')} → <strong>${esc(r.to_status||'removido')}</strong> · ${esc(r.change)}</div>`).join(''):'<div class="empty">Nenhuma alteração detectada entre as últimas sondas.</div>';
}

function renderMatrixRows(){
    const probes=comparisonCache.probes||[];
    const matrix=comparisonCache.matrix||[];
    const q=($('#matrixSearch')?.value||'').toLowerCase();
    const onlyDiv=Boolean($('#onlyDivergent')?.checked);

    const filtered=matrix.filter(row=>{
        const matchQ=!q||`${row.destination} ${row.vendor||''} ${row.category||''}`.toLowerCase().includes(q);
        if(!matchQ) return false;
        if(onlyDiv && probes.length>1){
            const states=new Set(probes.map(p=>row.probes[String(p.probe_id)]||'not_tested').filter(st=>st!=='not_tested'));
            return states.size>1;
        }
        return true;
    });

    const tbl=$('#comparisonMatrix');
    if(!tbl) return;
    if(!probes.length || !filtered.length){
        tbl.innerHTML='<tbody><tr><td class="empty">Nenhum dado comparativo encontrado para o filtro selecionado.</td></tr></tbody>';
        return;
    }

    const probeHeaders=probes.map(p=>`<th>${esc(p.probe)}<br><span style="font-weight:500;color:var(--muted);">${esc(p.network_label||'Segmento')}</span></th>`).join('');
    tbl.innerHTML=`<thead><tr><th>Destino</th><th>Fornecedor</th><th>Categoria</th>${probeHeaders}</tr></thead><tbody>`+
    filtered.slice(0,250).map(row=>{
        const cells=probes.map(p=>{
            const st=row.probes[String(p.probe_id)]||'not_tested';
            return `<td><span class="state ${esc(st)}">${esc(st)}</span></td>`;
        }).join('');
        return `<tr><td><strong>${esc(row.destination)}</strong></td><td>${esc(row.vendor)}</td><td><span class="badge">${esc(row.category)}</span></td>${cells}</tr>`;
    }).join('')+'</tbody>';
}

async function renderComparison(){
    comparisonCache=await api('/api/v1/assessment/comparison');
    const probes=comparisonCache.probes||[];
    $('#comparisonSummary').innerHTML=`<thead><tr><th>Sonda / Segmento</th><th>Score</th><th>Reachable</th><th>Partial</th><th>Blocked</th><th>Failed</th><th>Última Sonda</th></tr></thead><tbody>${probes.map(p=>`<tr><td><strong>${esc(p.probe)}</strong><br><span class="badge">${esc(p.network_label||'unlabeled')}</span></td><td><strong>${p.score}/100</strong></td><td>${p.reachable}</td><td>${p.partial}</td><td>${p.blocked}</td><td>${p.failed}</td><td>${new Date(p.started_at+'Z').toLocaleString('pt-BR')}</td></tr>`).join('')}</tbody>`;
    renderMatrixRows();
}

async function load(){
    const id=$('#probe').value;
    if(!id)return;
    const [s,h,ch]=await Promise.all([
        api(`/api/v1/assessment/summary?probe_id=${id}`),
        api(`/api/v1/assessment/history/${id}?limit=30`),
        api(`/api/v1/assessment/changes/${id}`)
    ]);
    if(!s.available){$('#lead').textContent='Sem dados de avaliação para esta sonda ainda.';return}
    const sc=s.score;
    $('#score').innerHTML=`<div class="score-ring" style="--pct:${sc.score}%"><div class="score-inner"><div class="score-num">${sc.score}</div><div class="score-band">${esc(sc.band)}</div></div></div>`;
    const exposed=s.scan.reachable+s.scan.partial;
    $('#lead').textContent=`A sonda selecionada testou ${s.scan.targets} endpoints de IA Generativa. ${exposed} demonstraram acessibilidade completa ou parcial no perímetro (${s.scan.blocked} bloqueados no firewall).`;
    $('#metrics').innerHTML=[
        card('Acessíveis / Parciais',exposed,'Exposição de saída'),
        card('Distribuição de Modelos',s.reachable_model_distribution,'Registry / CDN / Runtime'),
        card('AI APIs Expostas',s.reachable_ai_apis,'APIs acessíveis')
    ].join('');
    renderHistory(h);
    renderChanges(ch);
    $('#next').innerHTML=(s.next_phase||[]).map(x=>`<div class="change">• ${esc(x)}</div>`).join('');
    $('#pdf').href=`/api/v1/assessment/report.pdf?probe_id=${id}`;
    $('#csv').href=`/api/v1/assessment/report.csv?probe_id=${id}`;
    await renderComparison();
}

window.addEventListener('click',function(e){
    if(e.target===$('#probeModal')) window.closeProbeModal();
});

(async()=>{const p=await loadProbes();if(p.length)await load();else $('#lead').textContent='Nenhuma sonda com medições ainda.'})().catch(e=>alert(e.message));
$('#probe').addEventListener('change',load);
$('#refresh').addEventListener('click',async()=>{
    const btn=$('#refresh');
    btn.disabled=true;btn.textContent='Atualizando...';
    try{
        await loadProbes();await load();
        btn.textContent='Atualizado!';
        setTimeout(()=>{btn.textContent='Atualizar Dados';},900);
    }catch(e){alert(e.message);btn.textContent='Atualizar Dados';}
    finally{btn.disabled=false;}
});
if($('#matrixSearch')) $('#matrixSearch').addEventListener('input',renderMatrixRows);
if($('#onlyDivergent')) $('#onlyDivergent').addEventListener('change',renderMatrixRows);

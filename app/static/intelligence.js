const $=s=>document.querySelector(s);
const esc=s=>String(s??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
let all=[];
let selectedIds=new Set();

async function api(path,opts={}){
    const r=await fetch(path,{cache:'no-store',...opts});
    if(r.status===401){location.href='/login';throw new Error('login')}
    if(!r.ok)throw new Error(await r.text());
    return r.json();
}
function sourceLabel(x){
    const m={manual:'curated',manual_seed:'curated',vendor_docs:'vendor_docs',certificate_transparency:'certificate_transparency',observed_traffic:'observed_traffic'};
    return m[x]||x;
}
function srcs(r){return [...new Set((r.observations||[]).map(o=>sourceLabel(o.source_type)))]}

function updateBulkBar(){
    const bar=$('#bulkBar');
    const cnt=$('#bulkCount');
    if(!bar)return;
    if(selectedIds.size>0){
        bar.classList.add('active');
        cnt.textContent=`${selectedIds.size} ${selectedIds.size===1?'selecionado':'selecionados'}`;
    }else{
        bar.classList.remove('active');
    }
    const selAll=$('#selectAll');
    const visibleChks=document.querySelectorAll('.row-chk');
    if(selAll && visibleChks.length>0){
        selAll.checked=Array.from(visibleChks).every(c=>c.checked);
    }else if(selAll){
        selAll.checked=false;
    }
}

window.toggleRow=function(id,checked){
    if(checked) selectedIds.add(id);
    else selectedIds.delete(id);
    updateBulkBar();
};

window.toggleSelectAll=function(checked){
    document.querySelectorAll('.row-chk').forEach(chk=>{
        const id=Number(chk.value);
        chk.checked=checked;
        if(checked) selectedIds.add(id);
        else selectedIds.delete(id);
    });
    updateBulkBar();
};

window.clearSelection=function(){
    selectedIds.clear();
    document.querySelectorAll('.row-chk').forEach(c=>c.checked=false);
    updateBulkBar();
};

window.selectNoiseAssets=function(){
    const visibleIds=new Set(Array.from(document.querySelectorAll('.row-chk')).map(c=>Number(c.value)));
    let count=0;
    all.forEach(r=>{
        if(visibleIds.has(r.id) && r.is_noise){
            selectedIds.add(r.id);
            count++;
        }
    });
    if(count===0){
        alert('Nenhum subdomínio informativo (Docs/Status/Help) encontrado nos filtros atuais.');
        return;
    }
    render();
};

window.bulkDecide=async function(action, markEnterprise=false, govPrefix=null){
    if(selectedIds.size===0)return;
    const userNote=prompt(`Nota do analista para ${selectedIds.size} ativos (opcional):`);
    if(userNote===null && govPrefix===null) return;
    const finalNote=govPrefix ? `${govPrefix}${userNote?' '+userNote:''}` : (userNote||null);
    try{
        await api('/api/v1/assets/bulk-decision',{
            method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({
                asset_ids:Array.from(selectedIds),
                action,
                analyst_note:finalNote,
                mark_enterprise_approved:markEnterprise
            })
        });
        selectedIds.clear();
        updateBulkBar();
        await load();
    }catch(e){
        alert('Erro na ação em lote: '+e.message);
    }
};

window.quickReenum=function(domain,vendor,category){
    const parts=domain.split('.');
    const root=parts.length>2?parts.slice(-2).join('.'):domain;
    window.openReconModal();
    $('#reconDomain').value=root;
    $('#reconVendor').value=vendor;
    if(category && category!=='enterprise_approved') $('#reconCategory').value=category;
};

function render(){
    const q=$('#search').value.toLowerCase();
    const gf=$('#govFilter')?.value||'';
    const rf=$('#roleFilter')?.value||'';
    const rows=all.filter(r=>{
        const matchQ=!q||`${r.value} ${r.vendor} ${r.category} ${r.homologation_label||''} ${r.subdomain_role_label||''}`.toLowerCase().includes(q);
        const matchG=!gf||r.homologation_status===gf;
        const matchR=!rf||r.subdomain_role===rf;
        return matchQ && matchG && matchR;
    });
    const badge=$('#assetCountBadge');
    if(badge) badge.textContent=`${rows.length} ${rows.length===1?'ativo':'ativos'}`;
    
    $('#catalog').innerHTML='<thead><tr><th style="width:32px;"><input type="checkbox" id="selectAll" onchange="toggleSelectAll(this.checked)"></th><th>Value</th><th>Vendor</th><th>Vetor / Função</th><th>Category</th><th>Business Risk</th><th>Homologação</th><th>Confidence</th><th style="text-align:right;">Actions</th></tr></thead><tbody>'+
    rows.map(r=>{
        const rscore=r.risk_score??0;
        const rlvl=r.risk_level||'low';
        const hlabel=r.homologation_label||r.action;
        const hbadgeClass=r.homologation_status==='approved'?'allow':(r.homologation_status==='in_negotiation'?'api':(r.homologation_status==='block_pending'?'model':'block'));
        const roleCode=r.subdomain_role||'app_workspace';
        const roleLabel=r.subdomain_role_label||'App / Workspace';
        return `<tr>
        <td><input type="checkbox" class="row-chk" value="${r.id}" ${selectedIds.has(r.id)?'checked':''} onchange="toggleRow(${r.id},this.checked)"></td>
        <td><strong>${esc(r.value)}</strong></td>
        <td>${esc(r.vendor)}</td>
        <td><span class="role-tag ${esc(roleCode)}">${esc(roleLabel)}</span></td>
        <td><span class="badge">${esc(r.category)}</span></td>
        <td><span class="risk-pill ${esc(rlvl)}" title="${esc(r.business_impact||'')}">${rscore}/100 · ${esc(rlvl.toUpperCase())}</span></td>
        <td><span class="badge ${hbadgeClass}">${esc(hlabel)}</span></td>
        <td>${r.confidence}%</td>
        <td style="text-align:right;display:flex;gap:6px;justify-content:flex-end;">
            <button onclick="quickReenum('${esc(r.value)}','${esc(r.vendor)}','${esc(r.category)}')" title="Re-enumerar subdomínios">Re-enum</button>
            <button onclick="detail(${r.id})">Review</button>
        </td>
    </tr>`;}).join('')+'</tbody>';
    updateBulkBar();
}

async function load(){
    const a=$('#action').value;
    all=await api('/api/v1/assets?'+(a?'action='+encodeURIComponent(a):''));
    all.sort((x,y)=>(y.risk_score??0)-(x.risk_score??0) || y.confidence-x.confidence);
    const validIds=new Set(all.map(x=>x.id));
    selectedIds=new Set([...selectedIds].filter(id=>validIds.has(id)));
    render();
}

async function detail(id){
    const r=await api('/api/v1/assets/'+id);
    const ev=(r.observations||[]).map(o=>`<tr><td>${esc(sourceLabel(o.source_type))}</td><td>${esc(o.source_ref)}</td><td>${o.source_confidence}%</td><td>${esc(o.evidence)}</td></tr>`).join('');
    const d=$('#detail');
    d.style.display='block';
    d.innerHTML=`<div class="panel-head"><div><h2>${esc(r.value)}</h2><p>${esc(r.vendor)} · ${esc(r.category)} · Função: <strong>${esc(r.subdomain_role_label||'—')}</strong> · Attribution confidence ${r.confidence}% · Business Risk <strong>${r.risk_score}/100 (${esc((r.risk_level||'').toUpperCase())})</strong></p></div><span class="badge ${esc(r.action)}">${esc(r.homologation_label||r.action)}</span></div>
    <div class="section-status" style="margin-bottom:14px;"><strong>Avaliação de Impacto no Negócio:</strong> ${esc(r.business_impact||'—')}</div>
    <div class="table-wrap"><table><thead><tr><th>Source</th><th>Reference</th><th>Source confidence</th><th>Evidence</th></tr></thead><tbody>${ev}</tbody></table></div>
    <div style="display:flex;gap:8px;margin-top:16px;flex-wrap:wrap">
        <button class="btn-ok" onclick="decide(${r.id},'allow','[GOV:HOMOLOGADA]')">HOMOLOGAR (ALLOW)</button>
        <button class="btn-blue" onclick="decide(${r.id},'monitor','[GOV:EM_HOMOLOGACAO]')">EM HOMOLOGAÇÃO (MONITOR)</button>
        <button class="btn-danger" onclick="decide(${r.id},'block','[GOV:BLOQUEADA]')">BLOCK</button>
        <button onclick="decide(${r.id},'review','[GOV:NAO_HOMOLOGADA]')">NÃO HOMOLOGADA</button>
        <button onclick="decide(${r.id},'ignore',null)">IGNORE</button>
        <button class="primary" onclick="quickReenum('${esc(r.value)}','${esc(r.vendor)}','${esc(r.category)}')">Re-enumerar Subdomínios</button>
    </div>`;
    d.scrollIntoView({behavior:'smooth'});
}

async function decide(id,action,govPrefix=null){
    const note=prompt('Nota do analista (opcional):')||'';
    const finalNote=govPrefix ? `${govPrefix}${note?' '+note:''}` : (note||null);
    await api('/api/v1/assets/'+id+'/decision',{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,analyst_note:finalNote})});
    await load();
    await detail(id);
}

$('#refresh').onclick=async()=>{
    const btn=$('#refresh');
    btn.disabled=true;btn.textContent='Atualizando...';
    try{
        await load();
        btn.textContent='Atualizado!';
        setTimeout(()=>{btn.textContent='Atualizar';},900);
    }catch(e){alert(e.message);btn.textContent='Atualizar';}
    finally{btn.disabled=false;}
};$('#action').onchange=load;if($('#govFilter'))$('#govFilter').onchange=render;if($('#roleFilter'))$('#roleFilter').onchange=render;$('#search').oninput=render;load();

window.openReconModal = function() {
    const m = document.getElementById('reconModal');
    if (m) m.style.display = 'flex';
    document.getElementById('reconProgressContainer').style.display = 'none';
    const bar = document.getElementById('reconProgressBar');
    if (bar) bar.style.background = 'linear-gradient(90deg, #003b71, #00995d)';
    document.getElementById('submitRecon').style.display = 'block';
    document.getElementById('reconDomain').disabled = false;
    document.getElementById('reconVendor').disabled = false;
    document.getElementById('reconCategory').disabled = false;
};

window.closeReconModal = function() {
    const m = document.getElementById('reconModal');
    if (m) m.style.display = 'none';
};

window.submitRecon = async function() {
    const domainInput = document.getElementById('reconDomain');
    const vendorInput = document.getElementById('reconVendor');
    const categorySelect = document.getElementById('reconCategory');
    const btn = document.getElementById('submitRecon');
    const progressContainer = document.getElementById('reconProgressContainer');
    const progressText = document.getElementById('reconProgressText');
    const progressPct = document.getElementById('reconProgressPct');
    const progressBar = document.getElementById('reconProgressBar');
    
    const domain = domainInput ? domainInput.value.trim() : '';
    const vendor = vendorInput ? vendorInput.value.trim() : '';
    const category = categorySelect ? categorySelect.value : 'genai_web';
    
    if (!domain || !vendor) {
        alert('Por favor preencha o domínio e o fornecedor.');
        return;
    }
    
    btn.style.display = 'none';
    progressContainer.style.display = 'block';
    domainInput.disabled = true;
    vendorInput.disabled = true;
    categorySelect.disabled = true;
    progressBar.style.width = '5%';
    progressPct.textContent = '5%';
    progressText.textContent = 'Submetendo tarefa ao worker...';
    
    try {
        const res = await api('/api/v1/recon/domain', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain, vendor, category })
        });
        
        const taskId = res.task_id;
        
        const poll = setInterval(async () => {
            try {
                const statusRes = await api('/api/v1/tasks/' + taskId);
                
                if (statusRes.state === 'PROGRESS') {
                    const prog = statusRes.meta.progress || 10;
                    progressText.textContent = statusRes.meta.step || 'Processando...';
                    progressPct.textContent = prog + '%';
                    progressBar.style.width = prog + '%';
                } 
                else if (statusRes.state === 'SUCCESS') {
                    clearInterval(poll);
                    progressText.textContent = 'Concluído com sucesso!';
                    progressPct.textContent = '100%';
                    progressBar.style.width = '100%';
                    
                    setTimeout(() => {
                        window.closeReconModal();
                        domainInput.value = '';
                        vendorInput.value = '';
                        const total = (statusRes.result && statusRes.result.discovered_total) || 0;
                        if (total === 0) {
                            alert(`Nenhum subdomínio ativo encontrado para ${domain}.`);
                        }
                        load();
                    }, 1100);
                } 
                else if (statusRes.state === 'FAILURE') {
                    clearInterval(poll);
                    progressText.textContent = 'Erro: ' + (statusRes.error || 'Falha na execução');
                    progressBar.style.background = 'var(--danger)';
                    setTimeout(() => {
                        alert('Falha na tarefa de enumeração: ' + (statusRes.error || 'Consulte os logs do Celery.'));
                        window.closeReconModal();
                    }, 1500);
                }
            } catch(e) {
                console.error("Erro no polling: ", e);
            }
        }, 1000);
        
    } catch (e) {
        alert('Erro ao iniciar recon: ' + e.message);
        btn.style.display = 'block';
        progressContainer.style.display = 'none';
        domainInput.disabled = false;
        vendorInput.disabled = false;
        categorySelect.disabled = false;
    }
};

window.addEventListener('click', function(e) {
    const m = document.getElementById('reconModal');
    if (e.target === m) {
        window.closeReconModal();
    }
});

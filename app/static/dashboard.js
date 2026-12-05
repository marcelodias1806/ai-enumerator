const $=s=>document.querySelector(s);
const esc=s=>String(s??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
const fmt=n=>new Intl.NumberFormat('pt-BR').format(n||0);
let riskData={summary:{},vendors:[]};

async function api(p,opts={}){const r=await fetch(p,{cache:'no-store',...opts});if(r.status===401){location.href='/login';throw new Error('login')}if(!r.ok)throw new Error(`${r.status} ${r.statusText}`);return r.json()}
function card(l,v,n='',c=''){return `<div class="card ${c}"><div class="card-label">${esc(l)}</div><div class="card-value">${esc(v)}</div><div class="card-note">${esc(n)}</div></div>`}
function bars(el,rows){const e=$(el);if(!rows||!rows.length){e.innerHTML='<div class="empty">No scan data yet.</div>';return}const max=Math.max(...rows.map(x=>x.total||0),1);e.innerHTML=rows.map(x=>{const exposed=x.exposed||0;return `<div class="bar-row"><div class="bar-label">${esc(x.category)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(1,exposed/max*100)}%"></div></div><div class="bar-value">${exposed}/${x.total}</div></div>`}).join('')}
function table(rows){$('#vendorsTable').innerHTML='<thead><tr><th>Vendor</th><th>Reachable</th><th>Partial</th><th>Total</th><th>Exposure</th></tr></thead><tbody>'+rows.map(r=>{const exp=r.reachable+r.partial;const pct=r.total?Math.round(exp/r.total*100):0;return `<tr><td><strong>${esc(r.vendor)}</strong></td><td>${r.reachable}</td><td>${r.partial}</td><td>${r.total}</td><td><span class="badge ${pct>=75?'allow':pct>=30?'model':''}">${pct}%</span></td></tr>`}).join('')+'</tbody>'}
function renderFinding(f){return `<div class="finding ${esc(f.severity)}"><div><strong>${esc(f.title)}</strong><p>${esc(f.detail)}</p></div><span class="badge">${esc(f.severity)}</span></div>`}

function riskBarColor(score){
    if(score>=70) return 'var(--danger)';
    if(score>=45) return 'var(--warn)';
    if(score>=20) return 'var(--blue)';
    return 'var(--ok)';
}

function renderRiskTable(){
    const q=($('#riskSearch')?.value||'').toLowerCase();
    const govFilter=$('#riskGovFilter')?.value||'';
    const rows=(riskData.vendors||[]).filter(v=>{
        const matchQ=!q||`${v.vendor} ${v.business_owner||''} ${v.categories.join(' ')} ${v.top_exposed_endpoints.join(' ')}`.toLowerCase().includes(q);
        const matchG=!govFilter||v.homologation_status===govFilter;
        return matchQ && matchG;
    });

    const tbl=$('#riskRankingTable');
    if(!tbl) return;
    if(!rows.length){
        tbl.innerHTML='<tbody><tr><td class="empty">Nenhuma IA encontrada para o filtro selecionado.</td></tr></tbody>';
        return;
    }

    tbl.innerHTML=`<thead><tr>
        <th>IA / Fornecedor</th>
        <th>Risk Score</th>
        <th>Homologação &amp; Contratos</th>
        <th>Exposição Rede</th>
        <th>Impacto &amp; Risco LGPD</th>
        <th>Controle Recomendado</th>
        <th style="text-align:right;">Governança</th>
    </tr></thead><tbody>`+rows.map(v=>{
        const exposed=v.reachable_count+v.partial_count;
        const expBadge=v.homologation_status==='approved'
            ? `<span class="badge allow">${exposed}/${v.total_assets} ativos (OK)</span>`
            : (exposed>0
                ? `<span class="badge block">${exposed}/${v.total_assets} acessíveis</span>`
                : `<span class="badge">${v.blocked_count}/${v.total_assets} bloqueados</span>`);
        const sslTag=v.ssl_inspected_count>0?`<br><span class="badge model" style="margin-top:4px;">${v.ssl_inspected_count} SSL Inspected</span>`:'';
        const dpaTag=v.dpa_signed?'<span class="mini-tag ok">DPA OK</span>':'<span class="mini-tag">Sem DPA</span>';
        const retTag=v.zero_data_retention?'<span class="mini-tag ok">Zero Retention</span>':'';
        const ownerLine=v.business_owner?`<div style="font-size:10.5px;color:var(--muted);margin-top:3px;">Owner: ${esc(v.business_owner)}</div>`:'';
        const deadlineLine=v.review_deadline?`<div style="font-size:10.5px;color:var(--warn);margin-top:2px;">Prazo: ${esc(v.review_deadline)}</div>`:'';
        return `<tr>
            <td>
                <strong>${esc(v.vendor)}</strong><br>
                <span style="color:var(--muted);font-size:11px;">${esc(v.categories.join(', '))}</span>
                ${ownerLine}
            </td>
            <td>
                <div class="risk-bar-wrap">
                    <div class="risk-bar-bg"><div class="risk-bar-fill" style="width:${v.risk_score}%;background:${riskBarColor(v.risk_score)};"></div></div>
                    <span class="risk-pill ${esc(v.risk_level)}">${v.risk_score}/100</span>
                </div>
            </td>
            <td>
                <span class="gov-badge ${esc(v.homologation_status)}">${esc(v.homologation_label)}</span><br>
                ${dpaTag}${retTag}${deadlineLine}
            </td>
            <td>${expBadge}${sslTag}</td>
            <td class="wrap-cell">${esc(v.privacy_assessment)}</td>
            <td class="wrap-cell">${esc(v.recommended_control)}</td>
            <td style="text-align:right;">
                <button data-vendor="${esc(v.vendor)}" onclick="openGovModal(this.dataset.vendor)">Gerenciar</button>
            </td>
        </tr>`;
    }).join('')+'</tbody>';
}

window.openGovModal=function(vendorName){
    const v=(riskData.vendors||[]).find(x=>x.vendor===vendorName);
    if(!v) return;
    $('#govVendorName').value=v.vendor;
    $('#govModalTitle').textContent='Governança: '+v.vendor;
    $('#govStatus').value=(v.homologation_status==='block_pending')?'blocked':v.homologation_status;
    $('#govOwner').value=v.business_owner||'';
    $('#govDeadline').value=v.review_deadline||'';
    $('#govDpa').checked=Boolean(v.dpa_signed);
    $('#govZeroRet').checked=Boolean(v.zero_data_retention);
    $('#govPrivPts').value=v.privacy_risk_pts??7;
    $('#govPrivNotes').value=v.privacy_assessment||'';
    $('#govNote').value='';
    $('#govModal').style.display='flex';
};

window.closeGovModal=function(){
    const m=$('#govModal');
    if(m) m.style.display='none';
};

window.saveVendorGov=async function(){
    const vendor=$('#govVendorName').value;
    const status=$('#govStatus').value;
    const business_owner=$('#govOwner').value.trim();
    const review_deadline=$('#govDeadline').value.trim();
    const dpa_signed=$('#govDpa').checked;
    const zero_data_retention=$('#govZeroRet').checked;
    const privacy_risk_pts=Number($('#govPrivPts').value||7);
    const privacy_notes=$('#govPrivNotes').value.trim();
    const note=$('#govNote').value.trim();
    const btn=$('#saveGovBtn');
    btn.disabled=true;btn.textContent='Salvando...';
    try{
        await api(`/api/v1/risk/vendors/${encodeURIComponent(vendor)}/governance`,{
            method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({
                status,
                business_owner,
                review_deadline,
                dpa_signed,
                zero_data_retention,
                privacy_risk_pts,
                privacy_notes,
                note
            })
        });
        window.closeGovModal();
        await Promise.all([load(), loadRisk(), loadAuditLogs()]);
    }catch(e){
        alert('Erro ao salvar governança: '+e.message);
    }finally{
        btn.disabled=false;btn.textContent='Salvar Governança & Registrar Auditoria';
    }
};

async function loadRisk(){
    try{
        riskData=await api('/api/v1/risk/vendors');
        const s=riskData.summary||{};
        const kpiEl=$('#riskKpis');
        if(kpiEl){
            kpiEl.innerHTML=[
                card('Homologadas',fmt(s.approved_vendors),'Padrão corporativo aprovado','accent'),
                card('Em Homologação',fmt(s.in_negotiation_vendors),'Negociação contratual em curso',''),
                card('Não Homologadas',fmt((s.unapproved_vendors||0)+(s.block_pending_vendors||0)),`${s.critical_shadow_vendors||0} em risco crítico`,'danger'),
                card('Risco Médio Não Homologadas',`${s.average_shadow_risk_score||0}/100`,'Índice de exposição sem homologação',s.average_shadow_risk_score>=60?'warn':'accent')
            ].join('');
        }
        renderRiskTable();
    }catch(e){
        console.error('Risk ranking error:', e);
        const tbl=$('#riskRankingTable');
        if(tbl) tbl.innerHTML=`<tbody><tr><td><div class="error">Erro ao carregar matriz de risco: ${esc(e.message)}</div></td></tr></tbody>`;
    }
}

window.applyCorporateBaseline=async function(){
    const btn=$('#applyBaselineBtn');
    const msg='Aplicar baseline corporativo?\n• Google Gemini -> Homologada (Enterprise)\n• Anthropic (Claude) -> Em Homologação\n• Demais IAs não bloqueadas -> Não Homologada';
    if(!confirm(msg)) return;
    if(btn){btn.disabled=true;btn.textContent='Aplicando...';}
    try{
        const res=await api('/api/v1/risk/preset/corporate-baseline',{method:'POST'});
        alert('Baseline aplicado com sucesso!\nHomologados: '+res.updated.approved+' ativos\nEm Homologação: '+res.updated.in_negotiation+' ativos\nNão Homologados: '+res.updated.unapproved+' ativos');
        await Promise.all([load(), loadRisk(), loadAuditLogs()]);
    }catch(e){
        alert('Erro ao aplicar baseline: '+e.message);
    }finally{
        if(btn){btn.disabled=false;btn.textContent='Aplicar Baseline Corporativo';}
    }
};

// === Webhooks & Alertas Automáticos ===

window.openWebhookModal=function(){
    $('#whName').value='';
    $('#whUrl').value='';
    $('#webhookModal').style.display='flex';
};

window.closeWebhookModal=function(){
    const m=$('#webhookModal');
    if(m) m.style.display='none';
};

window.saveWebhook=async function(){
    const name=$('#whName').value.trim();
    const channel_type=$('#whType').value;
    const webhook_url=$('#whUrl').value.trim();
    if(!name || !webhook_url) return alert('Preencha o nome e a URL do webhook.');
    try{
        await api('/api/v1/alerts/webhooks',{
            method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({
                name,
                channel_type,
                webhook_url,
                on_firewall_regression:$('#whEvReg').checked,
                on_new_shadow_ai:$('#whEvShadow').checked,
                on_block_pending:$('#whEvBlock').checked
            })
        });
        window.closeWebhookModal();
        await Promise.all([loadAlerts(), loadAuditLogs()]);
    }catch(e){
        alert('Erro ao cadastrar webhook: '+e.message);
    }
};

window.deleteWebhook=async function(id){
    if(!confirm('Remover este webhook?')) return;
    try{
        await api('/api/v1/alerts/webhooks/'+id,{method:'DELETE'});
        await Promise.all([loadAlerts(), loadAuditLogs()]);
    }catch(e){
        alert('Erro ao remover webhook: '+e.message);
    }
};

window.testWebhooks=async function(){
    const btn=$('#testWebhookBtn');
    if(btn){btn.disabled=true;btn.textContent='Enviando...';}
    try{
        const res=await api('/api/v1/alerts/test',{method:'POST'});
        alert('Resultado do teste de alertas:\n'+res.delivery_status);
        await loadAlerts();
    }catch(e){
        alert('Erro no teste: '+e.message);
    }finally{
        if(btn){btn.disabled=false;btn.textContent='Testar Envio';}
    }
};

async function loadAlerts(){
    try{
        const [webhooks, events]=await Promise.all([
            api('/api/v1/alerts/webhooks'),
            api('/api/v1/alerts/events?limit=10')
        ]);
        const wt=$('#webhooksTable');
        if(wt){
            if(!webhooks.length){
                wt.innerHTML='<tbody><tr><td class="empty">Nenhum webhook configurado. Clique em "+ Novo Webhook".</td></tr></tbody>';
            }else{
                wt.innerHTML='<thead><tr><th>Canal</th><th>Tipo</th><th>Último Status</th><th></th></tr></thead><tbody>'+webhooks.map(w=>`<tr>
                    <td><strong>${esc(w.name)}</strong></td>
                    <td><span class="badge">${esc(w.channel_type.toUpperCase())}</span></td>
                    <td style="font-size:11px;color:var(--muted);">${esc(w.last_status||'Aguardando evento')}</td>
                    <td style="text-align:right;"><button onclick="deleteWebhook(${w.id})">Remover</button></td>
                </tr>`).join('')+'</tbody>';
            }
        }
        const et=$('#alertEventsTable');
        if(et){
            if(!events.length){
                et.innerHTML='<tbody><tr><td class="empty">Nenhum alerta disparado ainda.</td></tr></tbody>';
            }else{
                et.innerHTML='<thead><tr><th>Data (UTC)</th><th>Alerta</th><th>Entrega</th></tr></thead><tbody>'+events.map(e=>`<tr>
                    <td style="font-size:11px;color:var(--muted);">${new Date(e.created_at+'Z').toLocaleString('pt-BR')}</td>
                    <td class="wrap-cell"><strong>${esc(e.title)}</strong><br>${esc(e.detail)}</td>
                    <td><span class="badge ${e.delivered_count>0?'allow':''}">${esc(e.delivery_status)}</span></td>
                </tr>`).join('')+'</tbody>';
            }
        }
    }catch(e){
        console.warn('Alerts unavailable:', e);
    }
}

// === Trilha de Auditoria Imutável ===

async function loadAuditLogs(){
    try{
        const logs=await api('/api/v1/audit/logs?limit=15');
        const tbl=$('#auditLogTable');
        if(!tbl) return;
        if(!logs.length){
            tbl.innerHTML='<tbody><tr><td class="empty">Nenhuma alteração de governança registrada ainda.</td></tr></tbody>';
            return;
        }
        tbl.innerHTML='<thead><tr><th>Data/Hora</th><th>Analista</th><th>Escopo</th><th>Alvo</th><th>Transição</th><th>Ativos</th><th>Justificativa</th></tr></thead><tbody>'+logs.map(l=>`<tr>
            <td style="font-size:11px;color:var(--muted);">${new Date(l.created_at+'Z').toLocaleString('pt-BR')}</td>
            <td><strong>${esc(l.actor)}</strong></td>
            <td><span class="badge">${esc(l.scope)}</span></td>
            <td>${esc(l.target)}</td>
            <td style="font-size:11.5px;">${esc(l.previous_state||'—')} → <strong>${esc(l.new_state)}</strong></td>
            <td>${l.affected_count}</td>
            <td class="wrap-cell">${esc(l.justification||'—')}</td>
        </tr>`).join('')+'</tbody>';
    }catch(e){
        console.warn('Audit logs unavailable:', e);
    }
}

async function loadFeeds(){
    try{
        const info=await api('/api/v1/feeds/info');
        const sel=$('#feedSelector');
        if(sel && info.feeds){
            sel.innerHTML=info.feeds.map(f=>`<option value="${esc(f.path)}">${esc(f.label)}</option>`).join('');
        }
    }catch(e){
        console.warn('Feeds info unavailable:', e);
    }
}

window.copySelectedFeed=function(){
    const sel=$('#feedSelector');
    const path=sel?sel.value:'/feeds/block-all.txt';
    const fullUrl=window.location.origin+path;
    if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(fullUrl).then(()=>{
            alert('URL do Feed copiada com o token configurado:\n'+fullUrl);
        }).catch(()=>{
            prompt('Copie a URL do Feed:', fullUrl);
        });
    }else{
        prompt('Copie a URL do Feed:', fullUrl);
    }
};

async function load(){try{const d=await api('/api/v1/executive/overview');const s=d.scan;
const hb=$('#hardeningBanner');
if(hb && d.hardening_warnings && d.hardening_warnings.length){
    hb.classList.add('active');
    hb.innerHTML='<strong>⚠ Alerta de Hardening de Produção:</strong> '+d.hardening_warnings.map(w=>esc(w)).join(' | ');
}else if(hb){
    hb.classList.remove('active');
}
$('#statusStrip').innerHTML=`<strong>Exposure:</strong> <span class="state-good">${d.exposure_live?'LIVE':'NO SCAN'}</span> &nbsp;|&nbsp; <strong>Intelligence:</strong> <span class="state-good">${d.intelligence_live?'LIVE':'EMPTY'}</span> &nbsp;|&nbsp; <strong>Assessment:</strong> <span class="state-good">${d.exposure_live?'READY':'WAITING FOR SCAN'}</span>`;
if(!s){$('#overview').innerHTML=card('No live exposure scan','—','Run a scan from Exposure');$('#categories').innerHTML='<div class="empty">No scan data.</div>';$('#vendorsTable').innerHTML='';return}
$('#overview').innerHTML=[card('Exposure Score',`${d.score.score}/100`,`${d.score.band.toUpperCase()} · Derived from latest scan`,d.score.score>=50?'warn':'accent'),card('Reachable / Partial',fmt(s.exposed),`Source: latest scan · ${s.targets} targets`,'accent'),card('AI APIs HTTP Reachable',fmt(s.ai_api_reachable),'Source: latest live exposure scan'),card('Model Distribution Exposed',fmt(s.model_distribution_exposed),'Source: scan + intelligence classification','warn'),card('Blocked',fmt(s.blocked),'Source: scan · DNS resolved / TCP blocked','danger'),card('Last Scan',new Date(s.last_scan).toLocaleString('pt-BR'),'Source: probe measurement')].join('');bars('#categories',d.categories);table(d.vendors);const findings=d.findings||[];$('#findings').innerHTML=findings.length?findings.map(renderFinding).join(''):'<div class="empty">No findings.</div>';const i=d.intelligence;$('#intel').innerHTML=`<div class="intel-grid">${card('Catalog Assets',fmt(i.assets),'Known GenAI destinations')}${card('Vendors',fmt(i.vendors),'Classified ecosystems')}${card('High Confidence',fmt(i.high_confidence),'Confidence ≥ 80%')}${card('Review Queue',fmt(i.review_queue),'Awaiting analyst decision')}</div>`}catch(e){$('#overview').innerHTML=`<div class="error">Overview error: ${esc(e.message)}</div>`}}

window.addEventListener('click',function(e){
    if(e.target===$('#govModal')) window.closeGovModal();
    if(e.target===$('#webhookModal')) window.closeWebhookModal();
});

$('#refresh').onclick=async()=>{
    const btn=$('#refresh');
    btn.disabled=true;btn.textContent='Atualizando...';
    try{
        await Promise.all([load(),loadRisk(),loadAlerts(),loadAuditLogs(),loadFeeds()]);
        btn.textContent='Atualizado!';
        setTimeout(()=>{btn.textContent='Atualizar';},900);
    }finally{btn.disabled=false;}
};
if($('#riskSearch')) $('#riskSearch').oninput=renderRiskTable;
if($('#riskGovFilter')) $('#riskGovFilter').onchange=renderRiskTable;
load();loadRisk();loadAlerts();loadAuditLogs();loadFeeds();

const $=s=>document.querySelector(s);
const esc=s=>String(s??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c]));
const fmt=n=>new Intl.NumberFormat("pt-BR").format(n||0);

async function api(path,opts={}){
    const r=await fetch(path,{cache:'no-store',...opts});
    if(r.status===401){location.href='/login';throw new Error('login')}
    if(r.status===403){alert('Acesso restrito a administradores.');location.href='/dashboard';throw new Error('forbidden')}
    if(!r.ok)throw new Error(await r.text());
    return r.json();
}
function card(l,v,n="",c=""){return `<div class="card ${c}"><div class="card-label">${esc(l)}</div><div class="card-value">${esc(v)}</div><div class="card-note">${esc(n)}</div></div>`}

function genPassword(len=16){
    const chars="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";
    let out="";
    const arr=new Uint32Array(len);
    crypto.getRandomValues(arr);
    for(let i=0;i<len;i++) out+=chars[arr[i]%chars.length];
    return out;
}

window.fillStrongPass=function(){
    const pwd=genPassword(16);
    $('#newUserPass').value=pwd;
    if(navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(pwd).catch(()=>{});
    }
};

window.openUserModal=function(){
    $('#newUsername').value='';
    $('#newUserRole').value='viewer';
    $('#newUserPass').value=genPassword(16);
    $('#userModal').style.display='flex';
};

window.closeUserModal=function(){
    $('#userModal').style.display='none';
};

window.submitNewUser=async function(){
    const username=$('#newUsername').value.trim();
    const role=$('#newUserRole').value;
    const password=$('#newUserPass').value;
    if(!username || password.length<12){
        return alert('Preencha o usuário e uma senha com pelo menos 12 caracteres.');
    }
    const btn=$('#createUserBtn');
    btn.disabled=true;btn.textContent='Criando...';
    try{
        await api('/api/v1/admin/users',{
            method:'POST',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({username,role,password})
        });
        if(navigator.clipboard && navigator.clipboard.writeText){
            navigator.clipboard.writeText(`Usuário: ${username}\nSenha: ${password}`).catch(()=>{});
        }
        alert(`Usuário "${username}" criado com sucesso!\nAs credenciais foram copiadas para a área de transferência.`);
        window.closeUserModal();
        await loadUsers();
    }catch(e){
        alert('Erro ao criar usuário: '+e.message);
    }finally{
        btn.disabled=false;btn.textContent='Criar Usuário & Registrar Auditoria';
    }
};

window.changeUserRole=async function(userId,newRole){
    try{
        await api(`/api/v1/admin/users/${userId}`,{
            method:'PATCH',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({role:newRole})
        });
        await loadUsers();
    }catch(e){
        alert('Erro ao alterar perfil: '+e.message);
        await loadUsers();
    }
};

window.toggleUserActive=async function(userId,currentlyActive){
    try{
        await api(`/api/v1/admin/users/${userId}`,{
            method:'PATCH',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({is_active:!currentlyActive})
        });
        await loadUsers();
    }catch(e){
        alert('Erro ao alterar status do usuário: '+e.message);
    }
};

window.resetUserPassword=async function(userId,username){
    const suggested=genPassword(16);
    const pwd=prompt(`Nova senha para "${username}" (mínimo 12 caracteres):`, suggested);
    if(!pwd) return;
    if(pwd.length<12) return alert('A senha deve ter pelo menos 12 caracteres.');
    try{
        await api(`/api/v1/admin/users/${userId}`,{
            method:'PATCH',
            headers:{'Content-Type':'application/json'},
            body:JSON.stringify({password:pwd})
        });
        if(navigator.clipboard && navigator.clipboard.writeText){
            navigator.clipboard.writeText(pwd).catch(()=>{});
        }
        alert(`Senha de "${username}" redefinida e copiada para a área de transferência!`);
    }catch(e){
        alert('Erro ao redefinir senha: '+e.message);
    }
};

async function loadUsers(){
    const users=await api('/api/v1/admin/users');
    const activeCount=users.filter(u=>u.is_active).length;
    const adminCount=users.filter(u=>u.role==='admin').length;
    const analystCount=users.filter(u=>u.role==='analyst').length;
    const viewerCount=users.filter(u=>u.role==='viewer').length;

    $('#userKpis').innerHTML=[
        card('Total de Usuários',fmt(users.length),`${activeCount} contas ativas`),
        card('Administradores (Admin)',fmt(adminCount),'Gestão total e RBAC'),
        card('Analistas SecOps (Analyst)',fmt(analystCount),'Homologação, Recon e Sondas','accent'),
        card('Visualizadores (Viewer)',fmt(viewerCount),'Auditoria, Jurídico e Gestão','')
    ].join('');

    $('#usersTable').innerHTML='<thead><tr><th>ID</th><th>Usuário</th><th>Perfil (RBAC)</th><th>Status</th><th>Criado em</th><th>Último Login</th><th style="text-align:right;">Ações</th></tr></thead><tbody>'+
    users.map(u=>{
        const stBadge=u.is_active?'<span class="badge allow">ATIVO</span>':'<span class="badge block">INATIVO</span>';
        const created=u.created_at?new Date(u.created_at+'Z').toLocaleDateString('pt-BR'):'—';
        const lastLogin=u.last_login_at?new Date(u.last_login_at+'Z').toLocaleString('pt-BR'):'Nunca acessou';
        return `<tr>
            <td>#${u.id}</td>
            <td><strong>${esc(u.username)}</strong></td>
            <td>
                <select onchange="changeUserRole(${u.id},this.value)" style="padding:5px 8px;font-size:12px;">
                    <option value="viewer" ${u.role==='viewer'?'selected':''}>viewer (Somente Leitura)</option>
                    <option value="analyst" ${u.role==='analyst'?'selected':''}>analyst (Analista SecOps)</option>
                    <option value="admin" ${u.role==='admin'?'selected':''}>admin (Administrador)</option>
                </select>
            </td>
            <td>${stBadge}</td>
            <td style="font-size:12px;color:var(--muted);">${esc(created)}</td>
            <td style="font-size:12px;color:var(--muted);">${esc(lastLogin)}</td>
            <td style="text-align:right;display:flex;gap:6px;justify-content:flex-end;">
                <button onclick="resetUserPassword(${u.id},'${esc(u.username)}')">Redefinir Senha</button>
                <button onclick="toggleUserActive(${u.id},${u.is_active})">${u.is_active?'Desativar':'Ativar'}</button>
            </td>
        </tr>`;
    }).join('')+'</tbody>';
}

window.addEventListener('click',function(e){
    if(e.target===$('#userModal')) window.closeUserModal();
});

$('#refresh').onclick=async()=>{
    const btn=$('#refresh');
    btn.disabled=true;btn.textContent='Atualizando...';
    try{
        await loadUsers();
        btn.textContent='Atualizado!';
        setTimeout(()=>{btn.textContent='Atualizar';},900);
    }catch(e){alert(e.message);btn.textContent='Atualizar';}
    finally{btn.disabled=false;}
};
loadUsers().catch(e=>console.error(e));

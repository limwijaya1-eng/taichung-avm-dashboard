/* AVM v24.1.0 — GitHub Pages frontend and cross-origin FastAPI session. */
const AppAuth = (() => {
    // Public configuration only. The database credentials and session token never appear here.
    const FRONTEND_ORIGIN = 'https://limwijaya1-eng.github.io';
    const apiBaseUrl = 'https://evacuee-subzero-annuity.ngrok-free.dev';
    let identityPromise, identity, calculationTimer, activeReady = false;
    const $ = id => document.getElementById(id);
    const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    const originalFetch = window.fetch.bind(window);
    const authError = 'Request failed (請求失敗).';
    const connectionError = 'Cannot connect to the application server. Check the connection and try again (無法連線至應用程式伺服器，請確認連線後再試).';
    const forbidden = 'Administrator access required (僅限管理員存取).';
    const sessionError = 'Login required or session expired (請登入或登入已逾時).';
    const time = val => val ? new Intl.DateTimeFormat('en-CA', {timeZone:'Asia/Taipei',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).format(new Date(val)) : '—';
    const pageName = () => document.body.dataset.page || '';
    const gotoLogin = () => {
        identityPromise = null; identity = null;
        if (pageName() !== 'login') {
            document.documentElement.classList.add('avm-auth-pending');
            window.location.replace('index.html');
        }
    };
    function checkEnvironment() {
        if (window.top !== window.self || location.origin !== FRONTEND_ORIGIN || location.protocol !== 'https:') {
            throw new Error('Open the official HTTPS GitHub Pages application directly (請直接開啟正式 HTTPS GitHub Pages 應用程式).');
        }
    }
    // A fragment carries only subject-selection context, never credentials.
    // Unlike the old query string, it is not sent to the static hosting server.
    function dssParams() {
        return new URLSearchParams(location.hash.slice(1) || location.search.slice(1));
    }
    async function rawRequest(url, opts = {}) {
        checkEnvironment();
        const target = new URL(url, apiBaseUrl + '/');
        if (target.origin !== apiBaseUrl || !target.pathname.startsWith('/api/v1/') || target.username || target.password) {
            throw new Error('API destination rejected (拒絕 API 目的地).');
        }
        const method = (opts.method || 'GET').toUpperCase();
        const headers = new Headers(opts.headers || {});
        headers.set('ngrok-skip-browser-warning','true');
        let r;
        try {
            r = await originalFetch(target.href, {
                ...opts, method, headers, mode:'cors', credentials:'include',
                cache:'no-store', redirect:'error', referrerPolicy:'no-referrer'
            });
        } catch (_) { throw new Error(connectionError); }
        if ((r.headers.get('Content-Type') || '').toLowerCase().includes('text/html')) {
            throw new Error('Unexpected gateway response (閘道回應異常).');
        }
        return r;
    }
    async function message(response) {
        const data = await response.json().catch(() => ({}));
        return typeof data.detail === 'string' ? data.detail : authError;
    }
    async function getIdentity(force = false) {
        if (force) identityPromise = null;
        if (!identityPromise) identityPromise = (async () => {
            const abort = new AbortController();
            const timer = setTimeout(() => abort.abort(), 15000);
            try {
                const r = await rawRequest('/api/v1/auth/me', {signal:abort.signal});
                if (r.status === 401) { identity = null; return null; }
                if (!r.ok) throw new Error(await message(r));
                const result = await r.json();
                if (!result.user || !['admin','user'].includes(result.user.role) || typeof result.csrf_token !== 'string') throw new Error(authError);
                identity = result;
                return identity;
            } finally { clearTimeout(timer); }
        })().catch(e => {identityPromise = null; throw e;});
        return identityPromise;
    }
    function roleAllowed(info) {
        return document.body.dataset.requiredRole !== 'admin' || info.user.role === 'admin';
    }
    async function authorize() {
        const info = await getIdentity();
        if (!info) { gotoLogin(); throw new Error(sessionError); }
        if (!roleAllowed(info)) throw new Error(forbidden);
        return info;
    }
    async function request(url, opts = {}) {
        const info = await authorize();
        const method = (opts.method || 'GET').toUpperCase();
        const headers = new Headers(opts.headers || {});
        if (!['GET','HEAD','OPTIONS'].includes(method)) headers.set('X-CSRF-Token', info.csrf_token);
        const r = await rawRequest(url, {...opts,method,headers});
        if (r.status === 401) gotoLogin();
        return r;
    }
    async function json(url, opts = {}) {
        const response = await request(url, opts);
        if (!response.ok) throw new Error(await message(response));
        return response.json();
    }
    const submit = (url, method, data) => json(url, {method,headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
    function messageAt(id, text, error = false) {
        const el = $(id);
        if (el) {el.textContent = text; el.classList.toggle('error',error);}
    }
    function showGate(message) {
        document.documentElement.classList.add('avm-auth-pending');
        if ($('avm-gate-message')) $('avm-gate-message').textContent = message;
        if ($('avm-gate-links')) $('avm-gate-links').hidden = false;
        if ($('avm-gate-retry')) $('avm-gate-retry').onclick = () => location.reload();
    }
    async function logout() {
        try {await submit('/api/v1/auth/logout','POST',{});gotoLogin();}
        catch(e) {alert(e.message || authError);}
    }
    function logEvent(data) {
        // A frontend event is best-effort, distinct from authoritative server events.
        submit('/api/v1/auth/event','POST',data).catch(e => console.warn('Activity event not recorded:',e.message));
    }
    function logCalculation(data) {
        clearTimeout(calculationTimer);
        calculationTimer = setTimeout(() => logEvent(data),1000);
    }
    async function initLogin() {
        const form = $('login-form'), button = form.querySelector('button[type=submit]');
        try {checkEnvironment();}
        catch(e) {messageAt('login-message',e.message,true);return;}
        // Bind the handler before enabling any password field. Native form POST is blocked by CSP.
        form.addEventListener('submit', async event => {
            event.preventDefault();
            button.disabled = true;messageAt('login-message','Signing in (正在登入)…');
            try {
                const data = new FormData(form), username = String(data.get('username')).trim().toLowerCase();
                const abort = new AbortController(), timer = setTimeout(() => abort.abort(), 20000);
                let r;
                try {
                    r = await rawRequest('/api/v1/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password:data.get('password')}),signal:abort.signal});
                } finally {clearTimeout(timer);}
                if (!r.ok) throw new Error(await message(r));
                // Verify the browser actually accepted the partitioned cookie.
                // This avoids an infinite login redirect if all third-party cookies are blocked.
                form.elements.password.value='';
                const info = await getIdentity(true);
                if (!info || info.user.username !== username) {
                    throw new Error('Session cookie could not be established. Use an up-to-date Chrome or Edge browser and check cookie settings (無法建立登入 Cookie，請使用最新版 Chrome 或 Edge 並確認 Cookie 設定).');
                }
                form.reset();location.replace('dashboard.html');
            } catch(e) {messageAt('login-message',e.message || authError,true);form.elements.password.value='';}
            finally {button.disabled=false;}
        });
        try {
            const info = await getIdentity(true);
            if(info){location.replace('dashboard.html');return;}
            messageAt('login-message','');
        } catch(e) {
            messageAt('login-message',e.message || connectionError,true);
        }
        form.elements.username.disabled=false;
        form.elements.password.disabled=false;
        button.disabled=false;
        form.elements.username.focus();
    }
    const td = (tr, text) => {const cell=document.createElement('td');cell.textContent=text ?? '—';tr.append(cell);return cell;};
    function tag(cell, label, cls) {cell.textContent='';const span=document.createElement('span');span.textContent=label;span.className='status '+cls;cell.append(span);}
    function button(cell, label, fn) {const b=document.createElement('button');b.type='button';b.textContent=label;b.addEventListener('click',fn);cell.append(b);return b;}
    const roles = {admin:'Admin (管理員)',user:'User (使用者)'};
    async function initUsers() {
        const body=$('users-body'), dialog=$('user-dialog'), form=$('user-form');
        let mode, selected;
        function open(which, row) {
            mode=which;selected=row;form.reset();messageAt('dialog-message','');
            $('dialog-title').textContent=which==='create'?'Create user (新增帳號)':which==='edit'?'Edit '+row.username+' (編輯帳號)':'Reset password: '+row.username+' (重設密碼)';
            const fields={username:which==='create',full_name:which!=='reset',role:which!=='reset',active:which==='edit',password:which!=='edit',confirm:which!=='edit'};
            for (const [key,shown] of Object.entries(fields)) {
                const id=key==='full_name'?'full-name-field':key+'-field';
                $(id).hidden=!shown;form.elements[key].disabled=!shown;form.elements[key].required=shown;
            }
            if (row) {form.elements.full_name.value=row.full_name;form.elements.role.value=row.role;form.elements.active.value=String(row.active);}
            dialog.showModal();
        }
        async function load() {
            try {
                const data=await json('/api/v1/admin/users');body.replaceChildren();
                for (const u of data.items) {
                    const tr=document.createElement('tr');td(tr,u.username+(u.id===identity.user.id?' (You / 您)':''));td(tr,u.full_name);td(tr,roles[u.role]||u.role);tag(td(tr,''),u.active?'Active (啟用)':'Inactive (停用)',u.active?'active':'inactive');td(tr,time(u.last_login_at));td(tr,time(u.created_at));const c=td(tr,'');
                    button(c,'Edit (編輯)',()=>open('edit',u));button(c,'Reset password (重設密碼)',()=>open('reset',u));body.append(tr);
                }
            } catch(e){messageAt('user-message',e.message,true);}
        }
        $('create-user').onclick=()=>open('create');$('reload-users').onclick=load;$('cancel-user').onclick=()=>dialog.close();dialog.addEventListener('close',()=>form.reset());
        form.addEventListener('submit',async e=>{
            e.preventDefault();const btn=form.querySelector('[type=submit]');btn.disabled=true;messageAt('dialog-message','');
            try {
                const f=new FormData(form), data=Object.fromEntries(f);
                if(mode!=='edit'&&data.password!==data.confirm)throw new Error('Passwords do not match (密碼不一致).');
                if(mode==='create')await submit('/api/v1/admin/users','POST',{username:data.username,full_name:data.full_name,role:data.role,password:data.password});
                else if(mode==='edit')await submit('/api/v1/admin/users/'+selected.id,'PUT',{full_name:data.full_name,role:data.role,active:data.active==='true'});
                else await submit('/api/v1/admin/users/'+selected.id+'/password','POST',{password:data.password});
                const selfReset=mode==='reset'&&selected.id===identity.user.id;
                dialog.close();messageAt('user-message','Changes saved (已儲存).');
                if(selfReset){gotoLogin();return;}await load();
            }catch(e){messageAt('dialog-message',e.message,true);}
            finally{btn.disabled=false;}
        });
        await load();
    }
    const actions={
        initial_admin_created:'Initial administrator created (建立初始管理員)',login:'Login (登入)',login_rate_limited:'Login rate limited (限制登入)',logout:'Logout (登出)',dashboard_opened:'Dashboard opened (開啟儀表板)',dss_opened:'DSS opened (開啟估價系統)',zoning_admin_opened:'Zoning admin opened (開啟法規維護)',user_management_opened:'User management opened (開啟帳號管理)',activity_log_opened:'Activity log opened (開啟活動紀錄)',address_search:'Address search (門牌查詢)',address_candidates:'Address candidates (候選門牌)',building_address_selected:'Building selected (選擇建物)',zoning_lookup:'Zoning lookup (使用分區查詢)',subject_profile:'Subject profile (勘估標的資料)',zoning_options:'Zoning options (分區選項)',retrieve_comparables:'Retrieve comparables (搜尋比較標的)',time_adjustment:'Time adjustment (日期調整)',appraisal_calculated:'Appraisal calculation (估價計算)',export_master_excel:'Export evidence Excel (匯出特徵資料)',export_excel:'Export Excel (匯出試算表)',export_reviewed_excel:'Export reviewed Excel (匯出估價報告)',zoning_pdf:'Regulation PDF (法規PDF)',zoning_admin_query:'Regulation query (法規查詢)',zoning_admin_change:'Regulation change (法規修改)',user_list:'User list (帳號清單)',user_create:'Create user (新增帳號)',user_update:'Update user (更新帳號)',password_reset:'Password reset (重設密碼)',access_denied:'Access denied (拒絕存取)',request_denied:'Request denied (拒絕請求)',admin_page_denied:'Admin page denied (拒絕管理頁面存取)'
    };
    const outcomes={success:'Success (成功)',failed:'Failed (失敗)',denied:'Denied (拒絕)',not_found:'Not found (查無資料)',reported:'Reported (前端回報)'};
    async function initActivity() {
        const form=$('activity-filter'), body=$('activity-body');let page=1, seq=0;
        for(const [value,label] of Object.entries(actions)){const op=document.createElement('option');op.value=value;op.textContent=label;form.elements.action.append(op);}
        async function load(){
            const id=++seq;messageAt('activity-message','Loading (載入中)…');
            try{
                const q=new URLSearchParams();for(const [k,v] of new FormData(form)){if(v)q.set(k,v);}q.set('page',page);
                const data=await json('/api/v1/admin/activity?'+q);
                if(id!==seq)return;
                body.replaceChildren();for(const row of data.items){
                    const tr=document.createElement('tr');td(tr,time(row.created_at));td(tr,row.username||'—');td(tr,actions[row.action]||row.action);tag(td(tr,''),outcomes[row.outcome]||row.outcome,row.outcome);td(tr,row.source==='client'?'Client (前端)':'Server (伺服器)');td(tr,row.status_code);
                    const d=td(tr,Object.entries(row.details||{}).map(([k,v])=>k+': '+String(v)).join('\n')||'—');d.className='details';body.append(tr);
                }
                const pages=Math.max(1,Math.ceil(data.total/data.page_size));$('page-number').textContent=page+' / '+pages;$('prev-page').disabled=page<=1;$('next-page').disabled=page>=pages;
                messageAt('activity-message',data.total+' records (筆紀錄) · Retention (保存期限): '+data.retention_days+' days (天)');
            }catch(e){if(id===seq)messageAt('activity-message',e.message,true);}
        }
        form.addEventListener('submit',e=>{e.preventDefault();page=1;load();});form.addEventListener('reset',()=>setTimeout(()=>{page=1;load();},0));$('prev-page').onclick=()=>{if(page>1){page--;load();}};$('next-page').onclick=()=>{page++;load();};await load();
    }
    const pageEvents = {
        dashboard:['dashboard_opened','dashboard.html'],
        dss:['dss_opened','appraisal_dss.html'],
        zoning:['zoning_admin_opened','admin.html'],
        users:['user_management_opened','user_management.html'],
        activity:['activity_log_opened','activity_log.html']
    };
    function displayAccount(info) {
        const u=info.user;
        document.querySelectorAll('[data-account-name]').forEach(el=>el.textContent=u.username+' · '+(u.role==='admin'?'Admin (管理員)':'User (使用者)'));
        document.querySelectorAll('[data-admin-only]').forEach(el=>el.hidden=u.role!=='admin');
    }
    async function init() {
        const page=pageName();
        if(page==='login'){await initLogin();return;}
        try {
            checkEnvironment();
            if(page==='dss' && location.search) {
                // Support an old bookmarked query while moving subsequent navigation to fragments.
                const u=new URL(location.href);u.hash=dssParams().toString();u.search='';
                history.replaceState(null,'',u.href);
            }
            const info=await getIdentity();
            if(!info){gotoLogin();return;}
            if(!roleAllowed(info)) {
                showGate(forbidden);
                if(pageEvents[page]) rawRequest('/api/v1/auth/event',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':info.csrf_token},body:JSON.stringify({action:'admin_page_denied',page:pageEvents[page][1]})}).catch(()=>{});
                return;
            }
            displayAccount(info);
            document.querySelectorAll('[data-logout]').forEach(el=>el.addEventListener('click',logout));
            document.documentElement.classList.remove('avm-auth-pending');
            activeReady=true;
            if(pageEvents[page]){
                const [action,filename]=pageEvents[page], data={action,page:filename};
                if(page==='dss'){const p=dssParams();data.address=(p.get('address')||'').slice(0,500);data.match_level=(p.get('address_match_level')||'exact').slice(0,32);}
                logEvent(data);
            }
            if(page==='users')await initUsers();
            if(page==='activity')await initActivity();
        }catch(e){showGate(e.message||authError);}
    }
    // A static page restored from the browser back/forward cache must recheck the session.
    window.addEventListener('pageshow',e=>{if(e.persisted)location.reload();});
    document.addEventListener('visibilitychange',async()=>{
        if(document.hidden||!activeReady||pageName()==='login')return;
        try {
            document.documentElement.classList.add('avm-auth-pending');
            const previousUser=identity?.user?.id;
            const info=await getIdentity(true);
            if(!info){gotoLogin();return;}
            if(!roleAllowed(info)){showGate(forbidden);return;}
            if(previousUser!==info.user.id){location.reload();return;}
            displayAccount(info);document.documentElement.classList.remove('avm-auth-pending');
        }catch(e){showGate(e.message||authError);}
    });
    if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
    return {request,logEvent,logCalculation,escapeHtml,apiBaseUrl,dssParams};
})();

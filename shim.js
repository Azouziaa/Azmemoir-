/* Local backend client — same interface the page used before, but talking to /api (Netlify Functions) */
(function(){
  const TOKEN_KEY = 'az_token';
  const getToken = () => { try{ return localStorage.getItem(TOKEN_KEY); }catch(e){ return null; } };
  const setToken = t => { try{ t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY); }catch(e){} };
  const listeners = [];
  const emit = (event, session) => listeners.forEach(f => { try{ f(event, session); }catch(e){} });

  async function call(path, payload){
    const headers = { 'content-type':'application/json' };
    const t = getToken(); if(t) headers.authorization = 'Bearer ' + t;
    try{
      const res = await fetch('/api/' + path, { method:'POST', headers, body: JSON.stringify(payload) });
      const out = await res.json().catch(()=>({}));
      if(!res.ok) return { data:null, error: out.error || { message:'Request failed' } };
      return out;
    }catch(e){ return { data:null, error:{ message:'تعذّر الاتصال بالخادم' } }; }
  }

  class Query {
    constructor(table){ this.t = { table, filters:[], op:'select' }; }
    select(){ if(this.t.op === 'select') this.t.op = 'select'; return this; }
    insert(d){ this.t.op='insert'; this.t.data=d; return this; }
    update(d){ this.t.op='update'; this.t.data=d; return this; }
    upsert(d){ this.t.op='upsert'; this.t.data=d; return this; }
    delete(){ this.t.op='delete'; return this; }
    eq(col,value){ this.t.filters.push({col,value,op:'eq'}); return this; }
    in(col,value){ this.t.filters.push({col,value,op:'in'}); return this; }
    order(col,o){ this.t.order = { col, ascending: !(o && o.ascending === false) }; return this; }
    limit(n){ this.t.limit = n; return this; }
    single(){ this.t.single = true; return this; }
    then(resolve, reject){
      return call('db', this.t).then(r=>{
        if(r.error) return { data:null, error:r.error };
        let d = r.data;
        if(this.t.single){ d = (d && d[0]) || null; }
        return { data:d, error:null };
      }).then(resolve, reject);
    }
  }

  const sbClient = {
    from: table => new Query(table),
    auth: {
      async signUp({ email, password, options }){
        const r = await call('auth', { action:'signup', email, password, full_name: options && options.data && options.data.full_name });
        if(r.error) return { data:null, error:r.error };
        setToken(r.session.access_token); emit('SIGNED_IN', r.session);
        return { data:{ session:r.session, user:r.session.user }, error:null };
      },
      async signInWithPassword({ email, password }){
        const r = await call('auth', { action:'login', email, password });
        if(r.error) return { data:null, error:r.error };
        setToken(r.session.access_token); emit('SIGNED_IN', r.session);
        return { data:{ session:r.session, user:r.session.user }, error:null };
      },
      async signOut(){ setToken(null); emit('SIGNED_OUT', null); return { error:null }; },
      async getSession(){
        if(!getToken()) return { data:{ session:null } };
        const r = await call('auth', { action:'session' });
        if(r.error || !r.session){ setToken(null); return { data:{ session:null } }; }
        setToken(r.session.access_token);
        return { data:{ session:r.session } };
      },
      onAuthStateChange(cb){ listeners.push(cb); return { data:{ subscription:{ unsubscribe(){} } } }; },
      async resetPasswordForEmail(){
        return { error:{ message:'استعادة كلمة المرور بالبريد غير متاحة حالياً، تواصلي مع الإدارة.' } };
      },
      async updateUser({ password }){
        const r = await call('auth', { action:'change_password', password });
        return r.error ? { error:r.error } : { error:null };
      }
    },
    storage: {
      from(){
        return {
          async upload(path, file){
            const headers = { 'content-type': file.type || 'application/octet-stream' };
            const t = getToken(); if(t) headers.authorization = 'Bearer ' + t;
            try{
              const res = await fetch('/api/upload?path=' + encodeURIComponent(path), { method:'POST', headers, body:file });
              const out = await res.json().catch(()=>({}));
              if(!res.ok) return { data:null, error: out.error || { message:'فشل الرفع' } };
              return { data:{ path }, error:null };
            }catch(e){ return { data:null, error:{ message:'تعذّر الاتصال بالخادم' } }; }
          },
          getPublicUrl(path){ return { data:{ publicUrl:'/api/file/' + encodeURIComponent(path).replace(/%2F/g,'/') } }; }
        };
      }
    }
  };
  window.sbClient = sbClient;
})();

/*
 * Cryptomator for Copyparty
 * Build: 2026-12-18.3
 *
 * 1. Serve this file at /cryptomator.js. Protect it from user writes.
 * 2. Add --js-browser=/cryptomator.js to your Copyparty command
 *    or add this line under [global] in the config file:
 *      js-browser: /cryptomator.js
 * 3. Restart Copyparty and open the site over HTTPS or localhost.
 *
 * This file also runs as the service worker for the entire site.
 * For a subdirectory, set Service-Worker-Allowed: / on this file only.
 * The browser detects format 8 vaults automatically and unlocks them per tab.
 */
(() => {
'use strict';
// The only cached metadata is the public URL of each encrypted container.
// No decrypted paths, keys, passwords, or file bytes are put in Cache Storage.
(() => {
  'use strict';
  const roots=new Set();
  const catalog='copyparty-cm-roots-v1';
  globalThis.cmRoot=path=>[...roots].find(r=>path===r.slice(0,-1) || path.startsWith(r));
  // Copyparty's /.cpr/ico/folder is a compact label. Use its full grid
  // thumbnail at the public vault root, never the decrypted child path.
  globalThis.cmFolderIcon=(root,query)=>{
    const th=query.get('th');
    return root+'?th='+(/^[xwj]f?3?$/.test(th)?th:'w')+(query.has('raster')?'&raster':'');
  };
  globalThis.cmRemember=async path=>{
    if(!path.startsWith('/') || path==='/' || !path.endsWith('/') || path.includes('//')) return;
    roots.add(path);
    if(!globalThis.caches) return;
    const cache=await caches.open(catalog);
    await cache.put(path,new Response('1'));
  };
  globalThis.cmForget=async (path,persistent=false)=>{
    roots.delete(path);
    if(persistent && globalThis.caches) await (await caches.open(catalog)).delete(path);
  };
  globalThis.cmLoad=async ()=>{
    if(!globalThis.caches) return;
    const cache=await caches.open(catalog);
    for(const req of await cache.keys()) roots.add(new URL(req.url).pathname);
  };
  globalThis.cmVault=listing=>{
    const has=name=>listing?.files?.some(f=>f.href.split('?')[0]===name);
    return has('masterkey.cryptomator') && has('vault.cryptomator');
  };
})();

if(typeof ServiceWorkerGlobalScope!=='undefined' && self instanceof ServiceWorkerGlobalScope) {
  // Request router. Only the originating browser tab has the keys.
  'use strict';

  self.addEventListener('install',e=>e.waitUntil(self.skipWaiting()));
  self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));

  const fail = (msg,status=423)=>new Response(msg,{status,headers:{'Content-Type':'text/plain;charset=utf-8','Cache-Control':'no-store'}});
  async function relay(event, root) {
    const req = event.request;
    const client = event.clientId && await self.clients.get(event.clientId);
    if (!client) return fail('Open the folder in Copyparty first');
    const channel = new MessageChannel();
    const body = req.body ? await req.blob() : null;
    const result = await new Promise(resolve=>{
      const timer = setTimeout(()=>resolve(null),180000);
      channel.port1.onmessage = e=>{clearTimeout(timer);resolve(e.data);};
      client.postMessage({type:'cm-request',root,url:req.url,method:req.method,
        headers:[...req.headers],body},[channel.port2]);
    });
    channel.port1.close();
    if (!result) return fail('Folder locked');
    const headers = new Headers(result.headers);
    headers.set('Cache-Control','private, no-store');
    headers.set('X-Content-Type-Options','nosniff');
    headers.set('Referrer-Policy','no-referrer');
    headers.set('Content-Security-Policy',"default-src 'none'; sandbox");
    return new Response(req.method==='HEAD'?null:result.body,{status:result.status,headers});
  }

  async function shell(root) {
    const res = await fetch(root,{cache:'no-store',referrerPolicy:'no-referrer'});
    if (!res.ok || !res.headers.get('Content-Type')?.includes('text/html')) return res;
    const headers = new Headers(res.headers);
    for(const name of ['content-length','content-encoding','content-location']) headers.delete(name);
    headers.set('Cache-Control','no-store');
    return new Response(await res.text(),{headers});
  }

  // Supply Copyparty's own markdown/text editor to a frame in the unlocked tab.
  // The template is fetched with a fixed, non-secret path, never the plaintext path.
  async function editor(root) {
    const res=await fetch(root+'vault.cryptomator?edit',{cache:'no-store',referrerPolicy:'no-referrer'});
    if(!res.ok) return fail('Editor unavailable',res.status);
    const html=await res.text();
    const nonce=/<script nonce="([a-zA-Z0-9+/=]+)"/.exec(html)?.[1];
    if(!nonce || !html.includes('id="ht_md"')) return fail('Unexpected editor template');
    const source=html.replace(/<title>[^<]*<\/title>/,'<title>Copyparty</title>')
      .replace(/(<textarea id="mt"[^>]*>)[\s\S]*?<\/textarea>/,(_,tag)=>tag+'</textarea>'+
        '<script nonce="'+nonce+'" src="'+self.location.href.replace(/&/g,'&amp;').replace(/"/g,'&quot;')+'"></script>'+
        '<script nonce="'+nonce+'">window.cmFillEditor()</script>')
      .replace(/last_modified = \d+/, 'last_modified = window.cmModified')
      .replace(/"nohtml":\s*false/,'"nohtml":true');
    const headers=new Headers({'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
    headers.set('Content-Security-Policy',"default-src 'none'; script-src 'nonce-"+nonce+"' 'unsafe-eval'; img-src 'self' blob: data:; connect-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; worker-src 'self'; frame-ancestors 'self'; base-uri 'none'");
    return new Response(source,{headers});
  }

  const downloads=new Map();
  self.addEventListener('message',e=>{
    if(e.data?.type!=='cm-download' || !e.ports[0]) return;
    const {stream,name}=e.data;
    const path='/cm-download/'+crypto.randomUUID();
    downloads.set(path,{stream,name});
    e.ports[0].postMessage(path);
    setTimeout(()=>{
      if(downloads.delete(path)) stream.cancel().catch(()=>{});
    },30000);
  });
  function consume(path) {
    const entry=downloads.get(path);
    if(!entry) return fail('Expired download',404);
    downloads.delete(path);
    const filename=encodeURIComponent(entry.name).replace(/['()*]/g,c=>'%'+c.charCodeAt(0).toString(16));
    return new Response(entry.stream,{headers:{
      'Content-Type':'application/octet-stream','Cache-Control':'no-store',
      'Content-Disposition':"attachment; filename*=UTF-8''"+filename
    }});
  }

  const catalogReady=cmLoad();
  self.addEventListener('message',e=>{
    if(e.data?.type==='cm-sync') e.waitUntil(cmLoad().then(()=>e.ports[0].postMessage('ok')));
  });

  async function route(event,url) {
    const req=event.request;
    if(url.pathname.startsWith('/cm-download/')) return consume(url.pathname);
    await catalogReady;
    let root=cmRoot(url.pathname);
    if(!root && url.pathname!=='/' && url.pathname.endsWith('/') &&
        req.method==='GET' && (url.searchParams.has('ls') || url.searchParams.has('tree'))) {
      // Discover a vault on the first ordinary directory listing or tree expansion.
      const ls=url.searchParams.has('ls');
      const res=ls ? await fetch(req) : await fetch(url.pathname+'?ls',{cache:'no-store'});
      if(res.ok && res.headers.get('Content-Type')?.includes('json') && cmVault(await res.clone().json())) {
        root=url.pathname;
        await cmRemember(root);
      } else if(ls) return res;
    }
    if(!root) {
      for(const k of ['move','copy']) {
        const dest=url.searchParams.get(k);
        if(dest && cmRoot(new URL(dest,location.origin).pathname)) return fail('Cross-volume move is disabled',403);
      }
      return fetch(req);
    }
    // The parent listing owns the physical vault directory. Never forward a
    // request for a decrypted child or a batch of plaintext paths.
    if(req.method==='POST' && url.search==='?delete' && !req.body &&
       (url.pathname===root || url.pathname===root.slice(0,-1))) {
      const res=await fetch(req,{redirect:'error',referrerPolicy:'no-referrer'});
      if(res.status!==200 || (await res.clone().text()).includes('deleted 0 files (and 0')) return res;
      // A recursive delete can be partial. Keep routing protected until
      // Copyparty confirms the physical directory is gone.
      const after=await fetch(root+'?ls',{cache:'no-store',redirect:'error',referrerPolicy:'no-referrer'});
      await after.body?.cancel();
      if(after.status!==404) return fail('Could not confirm folder removal. Refresh the parent folder.',409);
      await cmForget(root,true);
      for(const tab of await self.clients.matchAll({type:'window'}))
        tab.postMessage({type:'cm-removed',root});
      return res;
    }
    // Grid mode eagerly loads icons for every folder on the current page.
    // A directory thumbnail never needs keys or access to its contents.
    if(req.method==='GET' && url.searchParams.has('th') &&
        (url.pathname.endsWith('/') || url.pathname===root.slice(0,-1)))
      return fetch(cmFolderIcon(root,url.searchParams),{referrerPolicy:'no-referrer'});
    if(req.destination==='iframe' && url.searchParams.has('cm-edit')) return editor(root);
    if(req.mode==='navigate' && req.method==='GET') return shell(root);
    return relay(event,root);
  }

  self.addEventListener('fetch',event=>{
    const req=event.request,url=new URL(req.url);
    if(url.origin!==location.origin || req.headers.has('X-CM-Encrypted') ||
        url.pathname.startsWith('/.cpr/') || url.pathname==='/') return;
    event.respondWith(route(event,url).catch(()=>fail('Could not reach the unlocked tab',503)));
  });
  return;
}

// Cryptomator format 8
(() => {
  'use strict';
  const enc = new TextEncoder();
  const decode = bytes => new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  const b64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const subtle = globalThis.crypto?.subtle;
  function check(ok, reason = 'Invalid vault data') {
    if (!ok) throw new Error(reason);
  }

  // RFC 7914. Web Crypto provides PBKDF2 but lacks ROMix.
  function salsa8(block, x) {
    x.set(block);
    function quarter(a, b, c, d) {
      let t = x[a] + x[d];
      x[b] ^= (t << 7) | (t >>> 25);
      t = x[b] + x[a];
      x[c] ^= (t << 9) | (t >>> 23);
      t = x[c] + x[b];
      x[d] ^= (t << 13) | (t >>> 19);
      t = x[d] + x[c];
      x[a] ^= (t << 18) | (t >>> 14);
    }
    for (let i = 0; i < 4; i++) {
      quarter(0,4,8,12); quarter(5,9,13,1); quarter(10,14,2,6); quarter(15,3,7,11);
      quarter(0,1,2,3); quarter(5,6,7,4); quarter(10,11,8,9); quarter(15,12,13,14);
    }
    for (let i = 0; i < 16; i++) block[i] += x[i];
  }

  async function scrypt(password, salt, N, r, signal) {
    check(Number.isInteger(N) && N > 1 && !(N & (N-1)) &&
      Number.isInteger(r) && r >= 1 && r <= 32 && N*r <= 1048576,
      'Unsupported scrypt parameters');
    const pass = enc.encode(password.normalize('NFC'));
    let key;
    try {key=await subtle.importKey('raw',pass,'PBKDF2',false,['deriveBits']);}
    finally {pass.fill(0);}
    const derive = (salt, bits) => subtle.deriveBits({name:'PBKDF2', hash:'SHA-256', iterations:1, salt}, key, bits);
    const words = 32*r;
    const x = new Uint32Array(await derive(salt, words*32));
    const v = new Uint32Array(N*words);
    const out = new Uint32Array(words);
    const block = new Uint32Array(16), scratch = new Uint32Array(16);
    try {
      for (let i = 0; i < 2*N; i++) {
        if (!(i % 2048)) {
          await new Promise(resolve => setTimeout(resolve, 0));
          signal?.throwIfAborted();
        }
        if (i < N) v.set(x, i*words);
        else {
          const offset = (x[words-16] & (N-1))*words;
          for (let j = 0; j < words; j++) x[j] ^= v[offset+j];
        }
        block.set(x.subarray(words-16));
        for (let j = 0; j < 2*r; j++) {
          for (let k = 0; k < 16; k++) block[k] ^= x[j*16+k];
          salsa8(block, scratch);
          out.set(block, ((j >> 1) + (j & 1)*r)*16);
        }
        x.set(out);
      }
      return new Uint8Array(await derive(x, 256));
    } finally {
      for (const a of [x,v,out,block,scratch]) a.fill(0);
    }
  }

  async function vaultFiles(password,signal) {
    const salt=random(8), cost=32768, block=8;
    const raw=await scrypt(password,salt,cost,block,signal);
    const combined=random(64);
    const base64=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes)));
    const token=bytes=>url64(bytes).replace(/=+$/,'');
    const json=obj=>token(enc.encode(JSON.stringify(obj)));
    async function sign(bytes,message) {
      const key=await subtle.importKey('raw',bytes,{name:'HMAC',hash:'SHA-256'},false,['sign']);
      return new Uint8Array(await subtle.sign('HMAC',key,message));
    }
    try {
      const kek=await subtle.importKey('raw',raw,'AES-KW',false,['wrapKey']);
      async function wrap(bytes) {
        const key=await subtle.importKey('raw',bytes,'AES-CTR',true,['encrypt']);
        return base64(await subtle.wrapKey('raw',key,kek,'AES-KW'));
      }
      const auth=combined.subarray(32);
      const version=new Uint8Array(4);
      new DataView(version.buffer).setUint32(0,999);
      const master={version:999,scryptSalt:base64(salt),scryptCostParam:cost,scryptBlockSize:block,
        primaryMasterKey:await wrap(combined.subarray(0,32)),hmacMasterKey:await wrap(auth),
        versionMac:base64(await sign(auth,version))};
      const head=json({kid:'masterkeyfile:masterkey.cryptomator',alg:'HS256',typ:'JWT'});
      const config=json({jti:crypto.randomUUID(),format:8,cipherCombo:'SIV_GCM',shorteningThreshold:220});
      const body=head+'.'+config;
      return {master,jwt:body+'.'+token(await sign(combined,enc.encode(body)))};
    } finally {raw.fill(0);combined.fill(0);}
  }

  async function unlock(jwt, master, password, signal) {
    const parts = jwt.trim().split('.');
    check(parts.length===3 && parts.every(p=>/^[A-Za-z0-9_-]+$/.test(p) &&
      url64(b64(p)).replace(/=+$/,'')===p),'Invalid vault configuration JWT');
    const [head, payload, signature] = parts;
    const {kid,alg,crit,b64:encoded}=JSON.parse(decode(b64(head)));
    check(kid==='masterkeyfile:masterkey.cryptomator' && ['HS256','HS384','HS512'].includes(alg) &&
      crit===undefined && (encoded===undefined || encoded===true),
      'Open a password-protected vault. Cryptomator Hub is unsupported.');
    const wrapped=[master.primaryMasterKey,master.hmacMasterKey].map(b64);
    const salt=b64(master.scryptSalt);
    check(salt.length>=8 && wrapped.every(v=>v.length===40),'Invalid masterkey.cryptomator');
    const raw=await scrypt(password,salt,master.scryptCostParam,master.scryptBlockSize,signal);
    let kek;
    try {kek=await subtle.importKey('raw',raw,'AES-KW',false,['unwrapKey']);}
    finally {raw.fill(0);}
    // The JWT key is the concatenation of both unwrapped keys. Only these
    // temporary handles need export permission, never the session keys.
    const combined = new Uint8Array(64);
    try {
      for(let i=0;i<2;i++) {
        let key;
        try {key=await subtle.unwrapKey('raw',wrapped[i],kek,'AES-KW','AES-CTR',true,['encrypt']);}
        catch {throw new Error('Incorrect password or damaged masterkey.cryptomator');}
        const bytes=new Uint8Array(await subtle.exportKey('raw',key));
        combined.set(bytes,32*i);
        bytes.fill(0);
      }
      signal?.throwIfAborted();
      const verifier = await subtle.importKey('raw', combined, {name:'HMAC', hash:'SHA-'+alg.slice(2)}, false, ['verify']);
      check(await subtle.verify('HMAC', verifier, b64(signature), enc.encode(head+'.'+payload)), 'Invalid signature on vault.cryptomator');
      const config = JSON.parse(decode(b64(payload)));
      check(config.format === 8 && ['SIV_GCM','SIV_CTRMAC'].includes(config.cipherCombo), 'This plugin supports vault format 8 with SIV_GCM or SIV_CTRMAC');
      const legacy=config.cipherCombo==='SIV_CTRMAC';
      const auth=await subtle.importKey('raw',combined.subarray(32),{name:'HMAC',hash:'SHA-256'},false,
        legacy?['sign','verify']:['verify']);
      // Format 8 takes its version from the signed JWT. Older key files
      // also carry a MAC over a separate uint32 version (normally 999).
      if(master.version!==undefined || master.versionMac!==undefined) {
        const version=new Uint8Array(4);
        check(Number.isInteger(master.version) && master.version>=0 && master.version<=0xffffffff &&
          typeof master.versionMac==='string','Invalid version or versionMac');
        new DataView(version.buffer).setUint32(0,master.version);
        check(await subtle.verify('HMAC',auth,b64(master.versionMac),version),'Invalid versionMac');
      }
      const ctr = await subtle.importKey('raw', combined.subarray(0,32), 'AES-CTR', false, ['encrypt','decrypt']);
      const gcm = legacy?null:await subtle.importKey('raw', combined.subarray(0,32), 'AES-GCM', false, ['encrypt','decrypt']);
      const mac = await subtle.importKey('raw', combined.subarray(32), 'AES-CBC', false, ['encrypt']);
      const hmac = legacy?auth:null;
      const threshold = config.shorteningThreshold ?? 220;
      check(Number.isInteger(threshold) && threshold >= 32 && threshold <= 255,'Unsupported filename shortening threshold');
      return {ctr, mac, gcm, hmac, threshold};
    } finally { combined.fill(0); }
  }

  // AES-CMAC and S2V (RFC 4493, RFC 5297).
  const zero = new Uint8Array(16);
  function dbl(x) {
    const y = x.map((b,i) => (b << 1) | (x[i+1] >>> 7));
    if (x[0] & 128) y[15] ^= 0x87;
    return y;
  }
  function xorEnd(x, y) {
    for (let i = 0; i < 16; i++) x[x.length-16+i] ^= y[i];
    return x;
  }
  function pad(x) {
    const y = new Uint8Array((Math.floor(x.length/16)+1)*16);
    y.set(x);
    y[x.length] = 128;
    return y;
  }
  async function s2v(key, data, ad) {
    async function lastBlock(x) {
      const result = await subtle.encrypt({name:'AES-CBC', iv:zero}, key, x);
      return new Uint8Array(result, x.length-16, 16); // skip Web Crypto's PKCS#7 block
    }
    const k1 = dbl(await lastBlock(zero));
    function cmac(x) {
      return lastBlock(x.length && !(x.length%16) ? xorEnd(x.slice(), k1) : xorEnd(pad(x), dbl(k1)));
    }
    let d = await cmac(zero);
    if (ad !== undefined) d = xorEnd(dbl(d), await cmac(ad));
    return cmac(data.length >= 16 ? xorEnd(data.slice(), d) : xorEnd(pad(data), dbl(d)));
  }
  function sivParams(tag) {
    const counter = tag.slice();
    counter[8] &= 127;
    counter[12] &= 127;
    return {name:'AES-CTR', counter, length:128};
  }
  async function directory(keys, id) {
    const data = enc.encode(id);
    const tag = await s2v(keys.mac, data);
    const cipher = await subtle.decrypt(sivParams(tag), keys.ctr, data);
    const hash = new Uint8Array(await subtle.digest('SHA-1', new Uint8Array([...tag,...new Uint8Array(cipher)])));
    let bits = 0, n = 0, name = '';
    for (const b of hash) {
      bits = (bits << 8) | b;
      n += 8;
      while (n >= 5) name += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[(bits >>> (n -= 5)) & 31];
    }
    return 'd/'+name.slice(0,2)+'/'+name.slice(2)+'/';
  }
  async function filename(keys, id, name) {
    check(name.endsWith('.c9r') && name.length<=4096);
    const bytes = b64(name.slice(0,-4));
    check(bytes.length>16 && url64(bytes)+'.c9r'===name,'Invalid encrypted entry name');
    const tag = bytes.slice(0,16);
    const data = new Uint8Array(await subtle.decrypt(sivParams(tag), keys.ctr, bytes.subarray(16)));
    const expected = await s2v(keys.mac, data, enc.encode(id));
    let diff = 0;
    for (let i=0; i<16; i++) diff |= expected[i] ^ tag[i];
    check(!diff, 'Filename authentication failed');
    const label=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data);
    check(label===label.normalize('NFC') && !/[\x00-\x1f/\\]/.test(label) &&
      label!=='.' && label!=='..','Invalid entry name');
    return label;
  }

  const blockSize = 32768;
  const batchSize = 32*blockSize;
  const random = n => crypto.getRandomValues(new Uint8Array(n));
  const url64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_');
  const headerSize = keys => keys.hmac ? 88 : 68;
  const stride = keys => blockSize + (keys.hmac ? 48 : 28);
  function cipherSize(keys,size) {
    const n=size+headerSize(keys)+Math.ceil(size/blockSize)*(stride(keys)-blockSize);
    check(Number.isSafeInteger(n) && Number.isSafeInteger(size) && size>=0,'Invalid file length');
    return n;
  }
  function plainSize(keys,size) {
    const payload=size-headerSize(keys);
    const n=payload-Math.ceil(payload/stride(keys))*(stride(keys)-blockSize);
    check(cipherSize(keys,n)===size,'Invalid encrypted file length');
    return n;
  }
  function concat(...parts) {
    const out=new Uint8Array(parts.reduce((n,b)=>n+b.byteLength,0));
    let pos=0;
    for(const b of parts) {
      out.set(b instanceof Uint8Array?b:new Uint8Array(b),pos);
      pos+=b.byteLength;
    }
    return out;
  }
  function associated(keys,nonce,index) {
    const data=new Uint8Array(8+nonce.length);
    data.set(nonce,keys.hmac?0:8);
    new DataView(data.buffer).setBigUint64(keys.hmac?16:0,BigInt(index));
    return data;
  }
  function streamOf(generator,signal) {
    const cancel=new AbortController();
    const combined=signal?AbortSignal.any([cancel.signal,signal]):cancel.signal;
    const iter=generator(combined);
    return new ReadableStream({
      async pull(ctrl) {
        combined.throwIfAborted();
        const {value,done}=await iter.next();
        if(done) ctrl.close();
        else ctrl.enqueue(value);
      },
      cancel(reason) {cancel.abort(reason);return iter.return();}
    },{highWaterMark:0});
  }

  async function decryptBlock(keys,key,block,aad=new Uint8Array()) {
    if (!keys.hmac) return new Uint8Array(await subtle.decrypt(
      {name:'AES-GCM',iv:block.subarray(0,12),additionalData:aad},key,block.subarray(12)));
    const signed=block.subarray(0,-32);
    if (!await subtle.verify('HMAC',keys.hmac,block.subarray(-32),concat(aad,signed)))
      throw new DOMException('Invalid MAC','OperationError');
    return new Uint8Array(await subtle.decrypt({name:'AES-CTR',counter:signed.subarray(0,16),length:128},key,signed.subarray(16)));
  }

  async function contentKey(keys,bytes) {
    check(bytes.length===headerSize(keys));
    const header=await decryptBlock(keys,keys.hmac?keys.ctr:keys.gcm,bytes);
    try {
      check(header.length===40);
      return await subtle.importKey('raw',header.subarray(8),keys.hmac?'AES-CTR':'AES-GCM',false,['decrypt']);
    } finally {header.fill(0);}
  }

  // CryptoFS writes one authenticated chunk even for the empty root ID.
  // This backup is optional on migrated vaults and does not sign the link
  // between a parent entry and its child directory.
  async function verifyDirectory(keys,id,bytes) {
    const h=headerSize(keys);
    const key=await contentKey(keys,bytes.subarray(0,h));
    if(!id && bytes.length===h) return;
    check(bytes.length===h+stride(keys)-blockSize+id.length,'Invalid dirid.c9r size');
    const nonce=bytes.subarray(0,keys.hmac?16:12);
    const data=await decryptBlock(keys,key,bytes.subarray(h),associated(keys,nonce,0));
    check(decode(data)===id,'Directory ID does not match dirid.c9r');
  }

  // A plaintext interval [start,end) needs the header and only the complete,
  // authenticated ciphertext records intersecting the requested interval.
  function decryptStream(keys,size,start,end,get,signal) {
    check(Number.isSafeInteger(start) && Number.isSafeInteger(end) && start>=0 && start<=end && end<=size);
    return streamOf(async function* (abort) {
      const h=headerSize(keys), step=stride(keys), total=cipherSize(keys,size);
      const bytes=await get(0,h,abort);
      const nonce=bytes.slice(0,keys.hmac?16:12);
      const key=await contentKey(keys,bytes);
      const last=Math.ceil(end/blockSize);
      for(let i=Math.floor(start/blockSize);i<last;) {
        const stop=Math.min(last,i+batchSize/blockSize);
        const lo=h+i*step,hi=Math.min(total,h+stop*step);
        const batch=await get(lo,hi,abort);
        check(batch.length===hi-lo,'Incomplete server response');
        const chunks=[];
        for(let j=i;j<stop;j++) {
          const pos=(j-i)*step;
          chunks.push(decryptBlock(keys,key,batch.subarray(pos,pos+step),associated(keys,nonce,j)));
        }
        const data=concat(...await Promise.all(chunks));
        abort.throwIfAborted();
        yield data.subarray(Math.max(0,start-i*blockSize),end-i*blockSize);
        i=stop;
      }
    },signal);
  }
  async function decryptFile(keys,bytes,signal) {
    const size=plainSize(keys,bytes.length);
    return new Response(decryptStream(keys,size,0,size,(a,b)=>bytes.subarray(a,b),signal)).blob();
  }

  async function seal(keys,key,iv,data,aad=new Uint8Array()) {
    if (!keys.hmac) return concat(iv,await subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},key,data));
    const cipher=await subtle.encrypt({name:'AES-CTR',counter:iv,length:128},key,data);
    return concat(iv,cipher,await subtle.sign('HMAC',keys.hmac,concat(aad,iv,cipher)));
  }

  // Normalize arbitrary stream boundaries to fixed-size batches, with one
  // partial final batch. The source is never read ahead of the consumer.
  async function* batches(source,signal) {
    const reader=source.getReader();
    const cancel=()=>reader.cancel(signal.reason).catch(()=>{});
    signal.addEventListener('abort',cancel,{once:true});
    let block=new Uint8Array(batchSize), used=0;
    try {
      for(;;) {
        signal.throwIfAborted();
        const {value,done}=await reader.read();
        if(done) break;
        for(let pos=0;pos<value.length;) {
          const n=Math.min(value.length-pos,block.length-used);
          block.set(value.subarray(pos,pos+n),used);
          pos+=n;used+=n;
          if(used===batchSize) {
            yield block;
            block=new Uint8Array(batchSize);
            used=0;
          }
        }
      }
      signal.throwIfAborted();
      if(used) yield block.subarray(0,used);
    } finally {
      signal.removeEventListener('abort',cancel);
      await reader.cancel().catch(()=>{});
      reader.releaseLock();
    }
  }
  function encryptStream(keys,file,signal,rootId=false) {
    const size=cipherSize(keys,file.size)+(rootId?stride(keys)-blockSize:0);
    return {size,progress:file.progress,stream:()=>streamOf(async function* (abort) {
      const header=random(40);
      header.fill(255,0,8);
      const nonce=random(keys.hmac?16:12);
      let key,sealed;
      try {
        key=await subtle.importKey('raw',header.subarray(8),keys.hmac?'AES-CTR':'AES-GCM',false,['encrypt']);
        sealed=await seal(keys,keys.hmac?keys.ctr:keys.gcm,nonce,header);
      } finally {header.fill(0);}
      yield sealed;
      if(rootId) yield await seal(keys,key,random(nonce.length),new Uint8Array(),associated(keys,nonce,0));
      let index=0,read=0;
      for await(const batch of batches(file.stream(),abort)) {
        read+=batch.length;
        check(read<=file.size,'The source changed during upload');
        const chunks=[];
        for(let i=0;i<batch.length;i+=blockSize)
          chunks.push(seal(keys,key,random(nonce.length),batch.subarray(i,i+blockSize),associated(keys,nonce,index++)));
        yield concat(...await Promise.all(chunks));
      }
      check(read===file.size,'Incomplete source data');
    },signal)};
  }
  async function encryptFile(keys,file,signal) {
    return new Response(encryptStream(keys,file,signal).stream()).blob();
  }

  async function diskName(keys,full) {
    return full.length>keys.threshold
      ? url64(new Uint8Array(await subtle.digest('SHA-1',enc.encode(full))))+'.c9s' : full;
  }
  async function target(keys, id, label) {
    const name = label.normalize('NFC');
    check(name && !/[\x00-\x1f/\\]/.test(name) && !/^\.{1,2}$/.test(name) &&
      name.length <= 255 && decode(enc.encode(name)) === name, 'Invalid name or name longer than 255 characters');
    const data = enc.encode(name);
    const tag = await s2v(keys.mac,data,enc.encode(id));
    const encrypted = await subtle.encrypt(sivParams(tag),keys.ctr,data);
    const full = url64([...tag,...new Uint8Array(encrypted)])+'.c9r';
    const disk=await diskName(keys,full);
    const short=disk!==full;
    const parent = await directory(keys,id);
    return {parent,full,short,path:parent+encodeURIComponent(disk)};
  }

  function client(root, signal, fetch = globalThis.fetch) {
    async function read(path, limit = 65536) {
      const response = await fetch(root + path, {signal, cache:'no-store', mode:'same-origin', redirect:'error'});
      check(response.ok, 'Copyparty returned HTTP '+response.status+'. Check read permissions and make sure the vault is complete.');
      return bounded(response,limit);
    }
    async function bounded(response,limit) {
      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const {done,value} = await reader.read();
        if (done) break;
        total += value.length;
        if (total > limit) {
          await reader.cancel();
          throw new Error('Response exceeds the size limit of '+Math.ceil(limit/1048576)+' MiB');
        }
        chunks.push(value);
      }
      const bytes = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk,offset);
        offset += chunk.length;
      }
      return bytes;
    }
    async function list(path,keys,id) {
      const {files,dirs} = JSON.parse(decode(await read(path+'?ls', 16*1048576)));
      if(keys && files.some(f=>f.href.split('?')[0]==='dirid.c9r'))
        await verifyDirectory(keys,id,await read(path+'dirid.c9r',172));
      const entries = [];
      for (const items of [dirs,files]) {
        for (const item of items) {
          const name = decodeURIComponent(item.href.split('?')[0].replace(/\/$/,'').split('/').pop());
          if (/^[\w=-]+\.c9[rs]$/.test(name) && name !== 'dirid.c9r') {
            entries.push({name,sz:item.sz,ts:item.ts, folder:items===dirs, path:path+encodeURIComponent(name)+(items===dirs?'/':'')});
          }
        }
      }
      return entries;
    }
    async function change(method,path,body,headers={},allowed=[],requestSignal=signal) {
      const res = await fetch(root+path,{method,body,headers,signal:requestSignal,mode:'same-origin',redirect:'error',cache:'no-store'});
      check(res.ok || allowed.includes(res.status), method+' · HTTP '+res.status+' — check permissions, WebDAV support and the file path');
      return res;
    }
    const move = (from,to,requestSignal=signal) => change('MOVE',from,undefined,{
      Destination:new URL(root+to,globalThis.location?.href).href,Overwrite:'F'
    },[],requestSignal);
    const tmp = parent => parent+'cp-'+crypto.randomUUID()+'.tmp';
    async function range(path,lo,hi,total,abort) {
      const res=await fetch(root+path,{signal:abort,cache:'no-store',mode:'same-origin',redirect:'error',
        headers:{Range:'bytes='+lo+'-'+(hi-1)}});
      const expected='bytes '+lo+'-'+(hi-1)+'/'+total;
      if (!(res.status===206 && res.headers.get('Content-Range')===expected) &&
          !(res.status===200 && lo===0 && hi===total)) {
        await res.body?.cancel();
        throw new Error('HTTP Range support is required. Check your proxy or refresh the folder if the file changed.');
      }
      const bytes=await bounded(res,hi-lo);
      check(bytes.length===hi-lo,'Incomplete Range response');
      return bytes;
    }
    function source(keys,row) {
      const total=cipherSize(keys,row.size);
      return {size:row.size,stream:(start=0,end=row.size)=>decryptStream(keys,row.size,start,end,
        (lo,hi,abort)=>range(row.path,lo,hi,total,abort),signal)};
    }
    async function put(path,body) {
      const headers={'Content-Type':'application/octet-stream'};
      let sent=0,parts=[],length=0;
      async function send() {
        const chunk=new Blob(parts);
        await change('PUT',path+(sent?'?apnd&append':''),chunk,headers);
        sent+=chunk.size;
        body.progress?.(sent,body.size);
        parts=[];length=0;
      }
      if(body instanceof Blob && body.size<=4*batchSize) {
        parts=[body];
      } else {
        for await(const chunk of body.stream()) {
          parts.push(chunk);length+=chunk.byteLength;
          if(length>=4*batchSize) await send();
        }
      }
      if(parts.length || !sent) await send();
      const head=await change('HEAD',path);
      check(sent===body.size && head.headers.get('Content-Length')===String(sent),'The server did not confirm the file size');
    }
    async function checkWrapper(path,folder,short) {
      const wrapper=JSON.parse(decode(await read(path+'/?ls',16*1048576)));
      const expected=[folder?'dir.c9r':'contents.c9r'];
      if(short) expected.push('name.c9s');
      check(!wrapper.dirs.length && wrapper.files.length===expected.length &&
        expected.every(name=>wrapper.files.some(f=>f.href.split('?')[0]===name)),'Unexpected entry contents');
    }
    async function guardVersion(keys,row) {
      const size=cipherSize(keys,row.size);
      const header=path=>range(path,0,headerSize(keys),size,signal);
      const initial=await header(row.path);
      return async path=>{
        const current=await header(path);
        check(initial.every((v,i)=>current[i]===v),'The file changed during upload. Refresh the folder.');
      };
    }
    async function publish(parent,dest,build,verifyBackup) {
      // MOVE with Overwrite:F keeps a concurrent upload from being silently overwritten.
      const stage = tmp(parent);
      const backup = tmp(parent);
      let saved = false;
      try {
        await build(stage);
        if (verifyBackup) {
          // Finish or roll back an in-progress swap even if the dialog is locked.
          signal.throwIfAborted();
          await move(dest,backup,AbortSignal.timeout(30000));
          saved = true;
          // Compare the actual displaced version, not a pre-MOVE snapshot.
          await verifyBackup(backup);
        }
        await move(stage,dest,saved?AbortSignal.timeout(30000):signal);
      } catch (err) {
        if (saved) {
          try { await move(backup,dest,AbortSignal.timeout(30000)); }
          catch { throw new Error('Could not restore the previous file. The backup is at '+backup); }
        }
        await change('DELETE',stage,undefined,{},[],AbortSignal.timeout(30000)).catch(()=>{});
        throw err;
      }
      if (saved) await change('DELETE',backup,undefined,{},[],AbortSignal.timeout(30000));
    }
    async function create(keys,id,label,file,existing) {
      const t = await target(keys,id,label);
      const isDir = file === null;
      if (existing) {
        const dest = t.path+(t.short?'/contents.c9r':'');
        check(!isDir && !existing.folder && existing.path===dest,'Cannot replace this entry');
        const blob = encryptStream(keys,file,signal);
        return publish(t.parent,dest,path=>put(path,blob),await guardVersion(keys,existing));
      }
      const blob = isDir ? null : encryptStream(keys,file,signal);
      await publish(t.parent,t.path,async stage=>{
        if (!isDir && !t.short) return put(stage,blob);
        await change('MKCOL',stage);
        if (t.short) await put(stage+'/name.c9s',new Blob([t.full]));
        if (!isDir) return put(stage+'/contents.c9r',blob);
        const child = crypto.randomUUID();
        const dir = await directory(keys,child);
        await change('MKCOL',dir.slice(0,4),undefined,{},[405]);
        await change('MKCOL',dir.slice(0,-1));
        const marker = new Blob([child]);
        await put(dir+'dirid.c9r',await encryptFile(keys,marker,signal));
        await put(stage+'/dir.c9r',marker);
      });
    }
    return {
      create,source,
      async createVault(name,password) {
        check(name && name.trim()===name && !/[\x00-\x1f/\\]/.test(name) && !name.endsWith('.') &&
          enc.encode(name).length<=255 && decode(enc.encode(name))===name,'Invalid folder name');
        check(password && decode(enc.encode(password))===password,'Enter a password');
        const dest=encodeURIComponent(name);
        const listing=await this.listing();
        check(!cmVault(listing),'Cannot create a vault inside another vault');
        check(![...listing.dirs,...listing.files].some(row=>
          decodeURIComponent(row.href.split('?')[0].replace(/\/$/,'').split('/').pop())===name),
          'A file or folder with that name already exists');
        const {master,jwt}=await vaultFiles(password,signal);
        const keys=await unlock(jwt,master,password,signal);
        const dir=await directory(keys,'');
        const marker=encryptStream(keys,new Blob(),signal,true);
        const stage=tmp('');
        await change('MKCOL',stage);
        try {
          for(const path of ['d',dir.slice(0,4),dir.slice(0,-1)]) await change('MKCOL',stage+'/'+path);
          await put(stage+'/'+dir+'dirid.c9r',marker);
          // Compare the uploaded files to the pair we already unlocked locally.
          for(const [file,data] of [['masterkey.cryptomator',JSON.stringify(master,null,2)],['vault.cryptomator',jwt]]) {
            const path=stage+'/'+file;
            await put(path,new Blob([data]));
            check(decode(await read(path))===data,'Could not verify '+file);
          }
          await verifyDirectory(keys,'',await read(stage+'/'+dir+'dirid.c9r',172));
          await move(stage,dest);
        } catch(err) {
          try { await change('DELETE',stage,undefined,{},[],AbortSignal.timeout(30000)); }
          catch { throw new Error(err.message+' Check for a temporary folder named '+stage+'.'); }
          throw err;
        }
      },
      async putNew(name,source) {
        check(name && name!=='.' && name!=='..' && !/[\0-\x1f/\\]/.test(name),'Invalid name');
        return publish('',encodeURIComponent(name),stage=>put(stage,source));
      },
      async rename(keys,id,row,label,destId=id) {
        const from = await target(keys,id,row.label);
        const to = await target(keys,destId,label);
        check(row.path === from.path+(row.folder?'/':from.short?'/contents.c9r':''),'The path changed');
        if (from.path === to.path) return;
        if (!from.short && !to.short) return move(from.path,to.path);
        if(row.folder || from.short) await checkWrapper(from.path,row.folder,from.short);
        const verify=row.folder?null:await guardVersion(keys,row);
        // Only the short-name wrapper changes. The encrypted file payload is unchanged.
        const body = row.folder ? new Blob([await this.child(row.path)]) : {
          size:cipherSize(keys,row.size),
          stream:()=>streamOf(async function* (abort) {
            const total=cipherSize(keys,row.size);
            for(let i=0;i<total;i+=batchSize) yield await range(row.path,i,Math.min(total,i+batchSize),total,abort);
          },signal)
        };
        await publish(to.parent,to.path,async stage=>{
          if (!to.short && !row.folder) return put(stage,body);
          await change('MKCOL',stage);
          if (to.short) await put(stage+'/name.c9s',new Blob([to.full]));
          await put(stage+(row.folder?'/dir.c9r':'/contents.c9r'),body);
        });
        if(verify) await verify(row.path);
        if(row.folder || from.short) await checkWrapper(from.path,row.folder,from.short);
        await change('DELETE',from.path);
      },
      async remove(keys,id,row,expectedId) {
        const t = await target(keys,id,row.label);
        check(row.path === t.path+(row.folder?'/':t.short?'/contents.c9r':''),'The path changed');
        if(row.folder || t.short) await checkWrapper(t.path,row.folder,t.short);
        if (row.folder) {
          const child = await this.child(row.path);
          check(expectedId===undefined || child===expectedId,'The folder changed');
          const path = await directory(keys,child);
          const listing = JSON.parse(decode(await read(path+'?ls',16*1048576)));
          check(!listing.dirs.length && listing.files.every(f=>f.href.split('?')[0]==='dirid.c9r'),
            'Only empty folders can be removed at this step');
          // Only unlink the parent entry. Never recursively delete an untrusted dir ID.
        }
        await change('DELETE',t.path);
      },
      async listing() {
        return JSON.parse(decode(await read('?ls',16*1048576)));
      },
      async permissions() {
        return (await this.listing()).perms || [];
      },
      async open(password) {
        const [jwt, master] = await Promise.all([read('vault.cryptomator'), read('masterkey.cryptomator')]);
        return unlock(decode(jwt), JSON.parse(decode(master)), password, signal);
      },
      async entries(keys,id) {
        const items = await list(await directory(keys,id),keys,id);
        const rows = [];
        const names=new Set();
        async function entry({name,folder,path,ts,sz}) {
          signal.throwIfAborted();
          try {
            const short = folder && name.endsWith('.c9s');
            const full = short ? decode(await read(path+'name.c9s',4096)) : name;
            check(await diskName(keys,full)===name,'Invalid shortened filename');
            const label = await filename(keys,id,full);
            check(!names.has(label),'Duplicate name in folder');
            names.add(label);
            const contents = short && (await list(path)).find(item => item.name === 'contents.c9r' && !item.folder);
            rows.push({label, path:contents ? contents.path : path, folder:folder && !contents,
              ts:contents ? contents.ts : ts, size:folder && !contents ? 0 : plainSize(keys,contents ? contents.sz : sz)});
          } catch {
            signal.throwIfAborted();
            rows.push({error:true,label:'Could not read this entry'});
          }
        }
        // Overlap Web Crypto and long-name lookups without creating one
        // pending network request per item in a large directory.
        let next=0;
        async function worker() {
          while(next<items.length) await entry(items[next++]);
        }
        await Promise.all(Array.from({length:Math.min(4,items.length)},worker));
        return rows.sort((a,b) => Number(!!b.folder)-Number(!!a.folder) || a.label.localeCompare(b.label));
      },
      async child(path) {
        const id = decode(await read(path+'dir.c9r', 36));
        check(id.length && /^[\x20-\x7e]+$/.test(id));
        return id;
      },
      async file(keys,path) {
        const res=await change('HEAD',path);
        const size=plainSize(keys,Number(res.headers.get('Content-Length')));
        return new Response(source(keys,{path,size}).stream()).blob();
      }
    };
  }


  const lib = {scrypt,s2v,client,directory,filename,unlock,decryptFile,encryptFile,target,check,streamOf,batches,cipherSize,plainSize,url64};
  if (typeof module !== 'undefined' && module.exports) module.exports = lib;
  globalThis.CmCrypto = lib;
})();

// Streaming stored ZIP / ZIP64 and ustar with PAX extensions. No file payloads
// are retained in the ZIP central directory.
(() => {
  'use strict';
  const {check,streamOf}=CmCrypto;
  const encode=s=>new TextEncoder().encode(s);
  const crcTable=Uint32Array.from({length:256},(_,i)=>{
    for(let b=0;b<8;b++) i=(i>>>1)^((i&1)?0xedb88320:0);
    return i;
  });
  const max32=0xffffffff;
  function record(length) {
    const bytes=new Uint8Array(length);
    const d=new DataView(bytes.buffer);
    return {bytes,u16:(p,n)=>d.setUint16(p,n,true),u32:(p,n)=>d.setUint32(p,n,true),
      u64:(p,n)=>d.setBigUint64(p,BigInt(n),true)};
  }
  function extra(values) {
    if(!values.length) return new Uint8Array();
    const x=record(4+values.length*8);
    x.u16(0,1);
    x.u16(2,values.length*8);
    values.forEach((n,i)=>x.u64(4+i*8,n));
    return x.bytes;
  }
  async function* payload(source,signal) {
    if(!source) return;
    let length=0;
    const reader=source.stream().getReader();
    const cancel=()=>reader.cancel().catch(()=>{});
    signal.addEventListener('abort',cancel,{once:true});
    try {
      for(;;) {
        signal.throwIfAborted();
        const {done,value}=await reader.read();
        if(done) break;
        length+=value.length;
        yield value;
      }
      check(length===source.size,'Incomplete file while creating the archive');
    } finally {
      signal.removeEventListener('abort',cancel);
      cancel();
    }
  }
  async function* zip(entries,signal) {
    const index=[];
    let offset=0,indexSize=0,zip64=false;
    for await(const {path,source,ts} of entries) {
      signal.throwIfAborted();
      const name=encode(path),size=source?.size || 0;
      const large=size>=max32,far=offset>=max32;
      zip64 ||= large || far;
      check(name.length<=65535,'ZIP entry path is too long');
      const date=new Date((ts||0)*1000);
      const sizes=large?[size,size]:[];
      const localExtra=extra(sizes);
      const header=record(30);
      header.u32(0,0x04034b50);
      header.u16(4,large?45:20);
      header.u16(6,0x808); // UTF-8 and trailing data descriptor
      header.u16(10,(date.getHours()<<11)|(date.getMinutes()<<5)|(date.getSeconds()>>1));
      header.u16(12,((Math.max(1980,date.getFullYear())-1980)<<9)|((date.getMonth()+1)<<5)|date.getDate());
      header.u32(18,Math.min(max32,size));
      header.u32(22,Math.min(max32,size));
      header.u16(26,name.length);
      header.u16(28,localExtra.length);
      yield header.bytes;
      yield name;
      if(localExtra.length) yield localExtra;
      let crc=-1;
      for await(const chunk of payload(source,signal)) {
        for(let i=0;i<chunk.length;i++) crc=crcTable[(crc^chunk[i])&255]^(crc>>>8);
        yield chunk;
      }
      const desc=record(large?24:16);
      desc.u32(0,0x08074b50);
      desc.u32(4,~crc);
      const writeSize=large?desc.u64:desc.u32;
      writeSize(8,size);
      writeSize(large?16:12,size);
      yield desc.bytes;
      const more=extra(far?[...sizes,offset]:sizes);
      const c=record(46+name.length+more.length);
      c.u32(0,0x02014b50);
      c.u16(4,45);
      c.bytes.set(header.bytes.subarray(4),6);
      if(far) c.u16(6,45);
      c.u32(16,~crc);
      c.u16(30,more.length);
      c.u32(38,source?0:16);
      c.u32(42,Math.min(offset,max32));
      c.bytes.set(name,46);
      c.bytes.set(more,46+name.length);
      index.push(c.bytes);
      indexSize+=c.bytes.length;
      offset+=30+name.length+localExtra.length+size+desc.bytes.length;
    }
    yield* index;
    if(zip64 || index.length>=65535 || indexSize>=max32 || offset>=max32) {
      const e=record(76);
      e.u32(0,0x06064b50);e.u64(4,44);e.u16(12,45);e.u16(14,45);
      e.u64(24,index.length);e.u64(32,index.length);
      e.u64(40,indexSize);e.u64(48,offset);
      e.u32(56,0x07064b50);e.u64(64,offset+indexSize);e.u32(72,1);
      yield e.bytes;
    }
    const end=record(22);
    end.u32(0,0x06054b50);
    end.u16(8,Math.min(65535,index.length));end.u16(10,Math.min(65535,index.length));
    end.u32(12,Math.min(max32,indexSize));end.u32(16,Math.min(max32,offset));
    yield end.bytes;
  }
  function tarHeader(name,size,ts,type) {
    const block=new Uint8Array(512);
    const field=(at,value)=>block.set(encode(value),at);
    const oct=(p,n,length=7)=>field(p,n.toString(8).padStart(length,'0'));
    field(0,name);
    oct(100,type==='5'?0o755:0o644);oct(108,0);oct(116,0);
    oct(124,size,11);oct(136,Math.floor(ts||0),11);
    field(148,'        ');field(156,type);field(257,'ustar\x0000');
    const sum=block.reduce((a,b)=>a+b,0);
    oct(148,sum,6);block[154]=0;
    return block;
  }
  function pax(key,value) {
    const data=' '+key+'='+value+'\n';
    const n=encode(data).length;
    let length=n+1;
    while(length!==n+String(length).length) length=n+String(length).length;
    return length+data;
  }
  const pad=n=>new Uint8Array((512-n%512)%512);
  async function* tar(entries,signal) {
    let index=0;
    for await(const {path,source,ts} of entries) {
      signal.throwIfAborted();
      const size=source?.size || 0,large=size>=2**33;
      const extended=path.length>100 || /[^ -~]/.test(path);
      const fields=(extended?pax('path',path):'')+(large?pax('size',size):'');
      if(fields) {
        const data=encode(fields);
        yield tarHeader('PaxHeaders/'+index,data.length,ts,'x');
        yield data;
        if(data.length%512) yield pad(data.length);
      }
      yield tarHeader(extended?'entry-'+index:path,large?0:size,ts,source?'0':'5');
      yield* payload(source,signal);
      if(size%512) yield pad(size);
      index++;
    }
    yield new Uint8Array(1024);
  }
  globalThis.cmArchive=(entries,format,signal)=>{
    const stream=streamOf(abort=>(format==='zip'?zip:tar)(entries,abort),signal);
    return format==='tgz'?stream.pipeThrough(new CompressionStream('gzip')):stream;
  };
})();

// Translation between the HTTP protocol of the Copyparty browser and a vault.
// All reads and writes to the real server use ciphertext paths.
(() => {
  'use strict';
  const {check,url64} = CmCrypto;
  const enc = encodeURIComponent;
  const mb = 1024*1024;
  const text = (body='OK',status=200,headers={}) =>
    ({status,body,headers:{'Content-Type':'text/plain;charset=utf-8',...headers}});
  const json = obj => text(JSON.stringify(obj),200,{'Content-Type':'application/json'});
  const types = {
    __proto__:null,
    jpg:'image/jpeg',jpeg:'image/jpeg',png:'image/png',gif:'image/gif',webp:'image/webp',avif:'image/avif',
    bmp:'image/bmp',mp4:'video/mp4',m4v:'video/mp4',webm:'video/webm',mov:'video/quicktime',mkv:'video/x-matroska',
    mp3:'audio/mpeg',flac:'audio/flac',ogg:'audio/ogg',opus:'audio/ogg',m4a:'audio/mp4',wav:'audio/wav',
    txt:'text/plain;charset=utf-8',md:'text/plain;charset=utf-8',pdf:'application/pdf',vtt:'text/vtt'
  };
  function ext(name) { return name.includes('.') ? name.split('.').pop().toLowerCase() : ''; }
  function checkedName(name) {
    check(name && name!=='.' && name!=='..' && !/[\0-\x1f/\\]/.test(name),'Invalid name');
    return name.normalize('NFC');
  }
  function parts(root,path) {
    check(cmRoot(path)===root,'This operation cannot span multiple volumes');
    return path.slice(root.length).split('/').filter(Boolean).map(s=>checkedName(decodeURIComponent(s)));
  }
  function visible(rows,dots) {
    return rows.filter(r=>!r.error && (dots || !r.label.startsWith('.')));
  }
  function uniqueName(rows,name) {
    const dot = name.lastIndexOf('.');
    const base = dot>0 ? name.slice(0,dot) : name, suffix = name.slice(base.length);
    for (let n=1; rows.some(r=>r.label===name); n++) name=base+' ('+n+')'+suffix;
    return name;
  }
  function responseFile(source,row,range) {
    const size = row.size;
    const headers = {'Content-Type':types[ext(row.label)] || 'application/octet-stream',
      'Last-Modified':new Date(row.ts*1000).toUTCString(),'X-Lastmod3':String(row.ts*1000),
      'Accept-Ranges':'bytes','Content-Length':String(size)};
    if (source && range) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (!m || !(m[1] || m[2])) return text('',416,{'Content-Range':'bytes */'+size});
      const start = m[1] ? Number(m[1]) : Math.max(0,size-Number(m[2]));
      const end = m[1] && m[2] ? Math.min(size-1,Number(m[2])) : size-1;
      if (start>end || start>=size) return text('',416,{'Content-Range':'bytes */'+size});
      headers['Content-Range']='bytes '+start+'-'+end+'/'+size;
      headers['Content-Length']=String(end-start+1);
      return text(source.stream(start,end+1),206,headers);
    }
    return text(source?source.stream():null,200,headers);
  }

  function memo(limit,ttl,signal) {
    const cache=new Map();
    const clear=()=>cache.clear();
    signal.addEventListener('abort',clear,{once:true});
    function get(key,load) {
      signal.throwIfAborted();
      const hit=cache.get(key);
      cache.delete(key);
      if(hit && hit.expires>Date.now()) {
        cache.set(key,hit);
        return hit.promise;
      }
      const entry={expires:Infinity};
      entry.promise=Promise.resolve().then(load).then(value=>{
        entry.expires=Date.now()+ttl;
        return value;
      },err=>{
        if(cache.get(key)===entry) cache.delete(key);
        throw err;
      });
      cache.set(key,entry);
      if(cache.size>limit) cache.delete(cache.keys().next().value);
      return entry.promise;
    }
    return {get,clear};
  }
  function searchFilter(query) {
    // Copyparty emits "name like *word* and not path like *..." from its UI.
    // Match literal terms; asterisks are the only wildcard.
    const conditions=query.split(/\s+and\s+(?=(?:not )?(?:path|name|size|date|up_at|tags)\s)/i);
    return conditions.map(raw=>{
      const token=raw.trim();
      const cmp=/^(size|date|up_at)\s*(>=|<=|>|<|=)\s*(.+)$/i.exec(token);
      if(cmp) {
        const [_,field,op,s]=cmp;
        const isSize=field.toLowerCase()==='size';
        const threshold=isSize?Number(s)*mb:Date.parse(s.replace(', ','T'))/1000;
        check(Number.isFinite(threshold),'Check the size or date');
        return row=>{
          const n=isSize?row.size:row.ts;
          return {'>':n>threshold,'<':n<threshold,'>=':n>=threshold,'<=':n<=threshold,'=':n===threshold}[op];
        };
      }
      const m=/^(not\s+)?(name|path|tags)\s+like\s+(.+)$/i.exec(token);
      const pattern=(m?m[3].replace(/^"|"$/g,''):'*'+token+'*').normalize('NFC').toLowerCase();
      const pieces=pattern.split('*');
      return (row,path)=>{
        const value=(m?.[2].toLowerCase()==='path'?path:row.label).toLowerCase();
        let pos=0;
        const match=pieces.every((p,i)=>{
          if(!i && !value.startsWith(p)) return false;
          if(i===pieces.length-1 && i) return value.endsWith(p) && pos<=value.length-p.length;
          const found=value.indexOf(p,pos);
          pos=found+p.length;
          return found>=0;
        });
        return m?.[1]?!match:match;
      };
    });
  }

  // Decode using a media element. Its Range reads go back through the virtual
  // filesystem, so seeking in a video never requires a full-file object URL.
  function thumbnailer(signal) {
    const cache=memo(128,60000,signal);
    const waiting=[];
    let busy=0;
    async function generate(path,video,option) {
      if(busy>=2) await new Promise(resolve=>waiting.push(resolve));
      busy++;
      const media=document.createElement(video?'video':'img');
      const abort=AbortSignal.any([signal,AbortSignal.timeout(15000)]);
      function until(event,run) {
        return new Promise((resolve,reject)=>{
          abort.throwIfAborted();
          const fail=()=>finish(new Error('Could not decode media'));
          const ok=()=>finish();
          function finish(err) {
            media.removeEventListener(event,ok);
            media.removeEventListener('error',fail);
            abort.removeEventListener('abort',fail);
            if(err) reject(err); else resolve();
          }
          abort.addEventListener('abort',fail);
          media.addEventListener(event,ok);
          media.addEventListener('error',fail);
          run();
        });
      }
      try {
        if(video) {media.muted=true;media.playsInline=true;media.preload='auto';}
        await until(video?'loadeddata':'load',()=>{media.src=path+'?cm-preview';});
        if(video && Number.isFinite(media.duration) && media.duration>0.15)
          await until('seeked',()=>{media.currentTime=Math.min(2,media.duration/5);});
        const width=video?media.videoWidth:media.naturalWidth;
        const height=video?media.videoHeight:media.naturalHeight;
        check(width && height);
        const canvas=document.createElement('canvas');
        const edge=option.includes('3')?768:256;
        const crop=!option.includes('f');
        const scale=Math.min(1,edge/(crop?Math.min(width,height):Math.max(width,height)));
        canvas.width=Math.max(1,Math.round((crop?Math.min(width,height):width)*scale));
        canvas.height=Math.max(1,Math.round((crop?Math.min(width,height):height)*scale));
        canvas.getContext('2d').drawImage(media,(canvas.width-width*scale)/2,(canvas.height-height*scale)/2,width*scale,height*scale);
        const out=await new Promise(resolve=>canvas.toBlob(resolve,'image/webp',0.82));
        check(out);
        return out;
      } finally {
        media.removeAttribute('src');
        if(video) media.load();
        busy--;
        waiting.shift()?.();
      }
    }
    return {clear:cache.clear,get:(path,row,video,opt)=>cache.get(
      JSON.stringify([row.path,row.size,row.ts,opt]),()=>generate(path,video,opt))};
  }

  function filesystem(root,api,keys,raw,signal) {
    // Do not keep a plaintext index outside the lifetime of this tab.
    const jobs=new Map(),folders=memo(192,20000,signal),ids=memo(512,20000,signal);
    const previews=thumbnailer(signal);
    function invalidate() {
      folders.clear();
      ids.clear();
      previews.clear();
    }
    const childId=path=>ids.get(path,()=>api.child(path));
    function read(id) {
      return folders.get(id,async()=>{
        const rows=await api.entries(keys,id);
        check(!rows.some(r=>r.error),'Could not verify the names in this folder');
        for(const row of rows) checkedName(row.label);
        return rows;
      });
    }
    let searchVersion=0;
    async function search({q='',n=125}) {
      const version=++searchVersion;
      const limit=Math.min(10000,Math.max(1,Number(n)||125));
      const filters=searchFilter(q);
      const hits=[],visited=new Set(),queue=[['',root.slice(1)]];
      for(let i=0;i<queue.length;i++) {
        const [id,base]=queue[i];
        if(visited.has(id)) continue;
        visited.add(id);
        for(const row of await read(id)) {
          if(version!==searchVersion) throw new Error('Search canceled');
          const rp=base+enc(row.label)+(row.folder?'/':'');
          if(filters.every(fn=>fn(row,decodeURIComponent(rp)))) {
            if(hits.length>=limit) return json({hits,tag_order:[],trunc:true});
            hits.push({rp,sz:row.size,ts:row.ts,tags:{}});
          }
          if(row.folder) queue.push([await childId(row.path),rp]);
        }
      }
      return json({hits,tag_order:[],trunc:false});
    }
    async function walk(names,create=false,ancestors=null) {
      let id='';
      for(const label of names) {
        const rows=await read(id);
        if (ancestors) ancestors.push({rows,label});
        let child=rows.find(r=>r.label===label);
        if (!child && create) {
          await write(id,label,null);
          child=(await read(id)).find(r=>r.label===label);
        }
        check(child?.folder,'Folder not found');
        id=await childId(child.path);
      }
      return id;
    }
    async function lookup(names) {
      const id=await walk(names.slice(0,-1));
      return {id,row:(await read(id)).find(r=>r.label===names.at(-1))};
    }
    async function ls(names,dots,fnugg) {
      const id=await walk(names);
      const [base,items]=await Promise.all([api.listing(),read(id)]);
      const files=[],dirs=[];
      for(const row of visible(items,dots)) {
        const href=enc(row.label)+(row.folder?'/':'');
        const suffix=row.label.includes('.') ? ext(row.label) : '';
        // Copyparty renders "lead" and "ext" as HTML. Only supply safe strings.
        (row.folder?dirs:files).push({href,sz:row.size,ts:row.ts,tags:{},
          ext:row.folder?'---':(/^[a-z0-9_+-]{1,16}$/.test(suffix)?suffix:''),
          lead:row.folder?'<a href="'+href+'?zip=crc" rel="nofollow">zip</a>':'-'});
      }
      if (!base.perms.includes('move')) base.perms=base.perms.filter(p=>p!=='write');
      return json({...base,dirs,files,fnugg:fnugg||'nei',taglist:[],readmes:['',''],logues:['',''],
        cfg:{...base.cfg,idx:false,itag:false,unlist:''}});
    }
    async function tree(names,top,dots) {
      const parents=[];
      const id=await walk(names,false,parents);
      const siblings=(rows,skip)=>visible(rows,dots).filter(r=>r.folder && r.label!==skip).map(r=>enc(r.label));
      let node={a:siblings(await read(id))};
      if (top==='.') return json(node);
      for (const {label,rows} of parents.reverse())
        node={a:siblings(rows,label),['k'+enc(label)]:node};
      const res=await raw(root+'?tree='+(dots?'&dots':''));
      check(res.ok,'Cannot access the folder tree');
      const base=await res.json();
      let parent=base;
      for (const part of root.split('/').filter(Boolean)) {
        const k=Object.keys(parent).find(k=>k.startsWith('k') &&
          decodeURIComponent(k.slice(1))===decodeURIComponent(part)) || 'k'+part;
        if (!parent[k]) parent[k]={a:[]};
        parent=parent[k];
      }
      for(const k of Object.keys(parent)) delete parent[k];
      Object.assign(parent,node);
      return json(base);
    }

    async function write(id,name,file,old) {
      if(old) check((await api.permissions()).includes('delete'),'You need delete permission to replace this file');
      await api.create(keys,id,checkedName(name),file,old);
      invalidate();
    }
    async function mkdir(names,label) {
      const path=label.replace(/\/+$/,'').split('/').map(checkedName);
      const id=await walk([...names,...path.slice(0,-1)],true);
      const name=path.at(-1);
      if ((await read(id)).some(r=>r.label===name)) return text('Already exists',405);
      await write(id,name,null);
      return text('Created',201,{'X-New-Dir':root.slice(1)+names.concat(path).map(enc).join('/')});
    }
    async function copyEntry(row,dest,name,visited=new Set()) {
      if (!row.folder) return write(dest,name,api.source(keys,row));
      const src=await childId(row.path);
      check(!visited.has(src) && src!==dest,'Cannot copy a folder into itself');
      visited.add(src);
      const children=await read(src);
      await write(dest,name,null);
      const next=(await read(dest)).find(r=>r.label===name);
      const child=await childId(next.path);
      for (const entry of children) await copyEntry(entry,child,entry.label,visited);
    }
    async function removeTree(parent,row) {
      if(!row.folder) return api.remove(keys,parent,row);
      const target=await childId(row.path);
      if(!(await read(target)).length) return api.remove(keys,parent,row,target);
      // dir.c9r is not authenticated. Reject aliases and cycles across the
      // entire reachable vault before deleting any of a folder's contents.
      const seen=new Set(['']);
      const queue=[{id:'',inside:false}],plan=[];
      for(let i=0;i<queue.length;i++) {
        const {id,inside}=queue[i];
        for(const item of await read(id)) {
          const selected=inside || item.path===row.path;
          let child;
          if(item.folder) {
            child=await childId(item.path);
            check(!seen.has(child),'Duplicate directory ID. Deletion stopped.');
            seen.add(child);
            queue.push({id:child,inside:selected});
          }
          if(selected) plan.push({id,item,child});
        }
      }
      check(plan[0]?.child===target,'The folder changed');
      // Delete only authenticated names in postorder. Never issue a recursive
      // DELETE against the data directory derived from a dir.c9r pointer.
      for(const {id,item,child} of plan.reverse()) await api.remove(keys,id,item,child);
    }
    async function change(url,names,headers) {
      const {row,id}=await lookup(names);
      if (!row) return text('Not found',404);
      const q=url.searchParams;
      if(q.has('delete')) {
        if(headers.has('If-Unmodified-Since')) {
          check(new Date(row.ts*1000).toUTCString()===headers.get('If-Unmodified-Since') &&
            String(row.size)===headers.get('X-CM-Size'),'The source file changed');
        }
        try {await removeTree(id,row);}
        finally {invalidate();}
        return text('deleted 1 files');
      }
      const copy=q.has('copy');
      const dst=q.get(copy?'copy':'move');
      // Copyparty includes the already percent-encoded destination after "?move=".
      const segments=parts(root,dst.split('/').map(enc).join('/'));
      const name=segments.pop();
      check(name && dst.startsWith('/'),'Invalid destination path');
      const target=await walk(segments);
      check(!(await read(target)).some(r=>r.label===name),'This name is already in use');
      if(row.folder) {
        const child=await childId(row.path);
        check(!names.every((n,j)=>n===segments[j]) &&
          child!==target,'Cannot move a folder into itself');
      }
      if(copy) await copyEntry(row,target,name);
      else await api.rename(keys,id,row,name,target);
      invalidate();
      return text('OK',201);
    }
    async function form(names,fd) {
      const act=fd.get('act');
      if(act==='mkdir') return mkdir(names,fd.get('name'));
      if(act==='tput') {
        const {id,row}=await lookup(names);
        check(row && !row.folder,'File not found');
        const mtime=Number(fd.get('lastmod'));
        if(mtime!==-1 && mtime!==row.ts*1000) return json({ok:false,lastmod:row.ts*1000,now:Date.now()});
        const file=new Blob([fd.get('body')]);
        await write(id,row.label,file,row);
        const saved=(await lookup(names)).row;
        return json({ok:true,lastmod:saved.ts*1000,size:file.size});
      }
      const id=await walk(names);
      if (act==='new_md') {
        const name=checkedName(fd.get('name'));
        if((await read(id)).some(r=>r.label===name)) return text('Already exists',405);
        await write(id,name,new Blob());
        return text('Created',201);
      }
      if(act==='bput') {
        for (const file of fd.getAll('f')) {
          const name=uniqueName(await read(id),checkedName(file.name));
          await write(id,name,file);
        }
        return text('OK',201);
      }
      return text('Unsupported operation',400);
    }

    // Up2k increases the hash block size after 256 chunks. With sprs=false
    // it sends unique chunks in order. Request repeated hashes in windows
    // so a reference near EOF never pins a whole file in the browser.
    function chunkSize(size) {
      let n=mb,step=mb/2;
      for(;;) {
        for(let m=1;m<=2;m++) {
          const count=Math.ceil(size/n);
          if(count<=256 || (n>=32*mb && count<=4096)) return n;
          n+=step;
          step*=m;
        }
      }
    }
    function discard(job) {
      clearTimeout(job.timer);
      jobs.delete(job.wark);
      job.chunks.clear();
      job.fragment=null;
      job.writer.abort(new Error('Upload interrupted')).catch(()=>{});
    }
    signal.addEventListener('abort',()=>{for(const job of jobs.values()) discard(job);},{once:true});
    function keep(job) {
      clearTimeout(job.timer);
      job.timer=setTimeout(()=>discard(job),600000);
    }
    async function handshake(url,names,req) {
      check(!req.srch,'Hash search is unavailable');
      check(Number.isSafeInteger(req.size) && req.size>=0,'Invalid file size');
      const unit=chunkSize(req.size);
      check(Array.isArray(req.hash) && req.hash.length===Math.ceil(req.size/unit) &&
        req.hash.every(h=>typeof h==='string' && /^[\w-]{44}$/.test(h)),'Invalid chunk list');
      const requested=checkedName(req.rand?req.name.replace(/^a\n/,''):req.name);
      const purl=decodeURIComponent(url.pathname);
      const signature=JSON.stringify([purl,req.size,req.hash]);
      let job=[...jobs.values()].find(j=>j.signature===signature && (j.name===requested || j.requested===requested));
      if(!job) {
        const id=await walk(names,true);
        const rows=await read(id);
        let name=req.rand?crypto.randomUUID():requested;
        let old=rows.find(r=>r.label===name);
        if(old) {
          if(req.replace==='skip'||(req.replace==='mt' && old.ts>=req.lmod))
            return json({name,purl,hash:[],wark:'skip'});
          if(req.replace!==true && req.replace!=='mt') {
            name=uniqueName(rows,name);
            old=undefined;
          }
        }
        check(!old?.folder,'A folder already has this name');
        const wark=crypto.randomUUID(),pipe=new TransformStream();
        job={name,requested,wark,signature,unit,hash:req.hash,size:req.size,chunks:new Map(),
          ordered:new Set(req.hash).size===req.hash.length,
          next:0,end:0,writer:pipe.writable.getWriter(),queue:Promise.resolve()};
        jobs.set(wark,job);
        job.done=write(id,name,{size:req.size,stream:()=>pipe.readable},old)
          .catch(err=>{job.error=err;job.writer.abort(err).catch(()=>{});});
      }
      keep(job);
      await job.queue;
      if(job.error) {discard(job);throw job.error;}
      if(job.next===job.end) {
        job.chunks.clear();
        job.end=job.ordered?job.hash.length:Math.min(job.hash.length,job.next+Math.max(1,Math.floor(16*mb/unit)));
      }
      const missing=[...new Set(job.hash.slice(job.next,job.end).filter(h=>!job.chunks.has(h)))];
      if(!missing.length) {
        check(job.next===job.hash.length,'Some chunks are still missing');
        try {
          await job.writer.close();
          await job.done;
          if(job.error) throw job.error;
        } finally {clearTimeout(job.timer);jobs.delete(job.wark);}
      }
      return json({name:job.name,purl,wark:job.wark,hash:missing,sprs:false});
    }
    async function putChunks(headers,body) {
      const job=jobs.get(headers.get('X-Up2k-Wark'));
      if(!job) return text('unknown wark',400);
      keep(job);
      const h=headers.get('X-Up2k-Hash').split(',')[0];
      const task=job.queue.then(async()=>{
        if(job.error) throw job.error;
        let idx=job.hash.indexOf(h);
        check(idx>=0,'Unknown chunk');
        if(job.ordered) check(idx===job.next,'Unexpected up2k chunk order');
        const offset=Number(headers.get('X-Up2k-Subc')||0);
        check(body.size>0,'Empty chunk');
        if(headers.has('X-Up2k-Subc')) {
          if(!offset) job.fragment={hash:h,blob:new Blob()};
          check(job.fragment?.hash===h && offset===job.fragment.blob.size,'Invalid chunk offset');
          const joined=new Blob([job.fragment.blob,body]);
          if(joined.size<Math.min(job.unit,job.size-idx*job.unit)) {
            job.fragment.blob=joined;
            return text();
          }
          body=joined;
          job.fragment=null;
        }
        for(let pos=0;pos<body.size;pos+=job.unit,idx++) {
          const chunk=body.slice(pos,pos+job.unit);
          const digest=await crypto.subtle.digest('SHA-512',await chunk.arrayBuffer());
          const hash=url64(new Uint8Array(digest,0,33));
          check(hash===job.hash[idx] && (job.ordered || job.hash.slice(job.next,job.end).includes(hash)),
            'Invalid up2k chunk');
          job.chunks.set(hash,chunk);
        }
        while(job.next<job.end && job.chunks.has(job.hash[job.next])) {
          const hash=job.hash[job.next];
          const chunk=job.chunks.get(hash);
          check(chunk.size===Math.min(job.unit,job.size-job.next*job.unit),'Invalid chunk length');
          for await(const bytes of chunk.stream()) await job.writer.write(bytes);
          job.next++;
          if(job.ordered || !job.hash.slice(job.next,job.end).includes(hash)) job.chunks.delete(hash);
        }
        return text();
      });
      job.queue=task.catch(()=>{});
      return task;
    }
    async function* archive(id,prefix,selection,visited=new Set()) {
      check(!visited.has(id),'Duplicate directory ID in archive');
      visited.add(id);
      for(const row of await read(id)) {
        if(selection && !selection.includes(row.label)) continue;
        const path=prefix+checkedName(row.label);
        if(row.folder) {
          yield {path:path+'/',source:null,ts:row.ts};
          yield* archive(await childId(row.path),path+'/',null,visited);
        } else yield {path,source:api.source(keys,row),ts:row.ts};
      }
    }
    async function handle({url:href,method,body,headers:input,selection,formData,importFile}) {
      signal.throwIfAborted();
      const url=new URL(href);
      const q=url.searchParams;
      const names=parts(root,url.pathname);
      const headers=new Headers(input);
      if(method==='POST') {
        if(q.has('srch')) return search(JSON.parse(await body.text()));
        if(importFile) {
          const {id,row}=await lookup(names);
          check(!row,'This name is already in use');
          const label=names.at(-1);
          await write(id,label,importFile);
          const saved=(await read(id)).find(item=>item.label===label);
          check(saved && !saved.folder && saved.size===importFile.size,
            'Could not verify the saved file. Refresh the destination folder.');
          return text('Created',201);
        }
        if(formData) return form(names,formData);
        if(q.has('delete')||q.has('copy')||q.has('move')) return change(url,names,headers);
        if(headers.has('X-Up2k-Wark')) return putChunks(headers,body);
        if(headers.get('Content-Type')?.startsWith('multipart/form-data'))
          return form(names,await new Response(body,{headers}).formData());
        if(headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded'))
          return text('Server messages disabled',403);
        return handshake(url,names,JSON.parse(await body.text()));
      }
      if(method!=='GET' && method!=='HEAD') return text('Unsupported operation',405);
      if(q.has('zip') || q.has('tar')) {
        const format=q.has('zip')?'zip':q.get('tar')==='gz'?'tgz':'tar';
        const type={zip:'application/zip',tar:'application/x-tar',tgz:'application/gzip'}[format];
        return text(cmArchive(archive(await walk(names),'',selection),format,signal),200,{'Content-Type':type});
      }
      if(q.has('ls')) return ls(names,q.has('dots'),headers.get('Fnugg'));
      if(q.has('tree')) return tree(names,q.get('tree'),q.has('dots'));
      if(q.has('th') && url.pathname.endsWith('/')) return icon(cmFolderIcon(root,q));
      const {row}=await lookup(names);
      if(!row || row.folder) return text('Not found',404);
      if(q.has('th')) {
        const type=types[ext(row.label)] || '';
        if(/^(image|video)\//.test(type)) {
          try {
            const blob=await previews.get(url.pathname,row,type.startsWith('video/'),q.get('th'));
            return text(blob,200,{'Content-Type':blob.type});
          } catch {signal.throwIfAborted();}
        }
        return icon('/.cpr/ico/'+(type?ext(row.label):'file'));
      }
      const source=method==='HEAD'?null:api.source(keys,row);
      if(q.has('cm-text') && row.size>2*mb) return responseFile(source,row,'bytes=0-'+(2*mb-1));
      return responseFile(source,row,headers.get('Range'));
    }
    async function icon(url) {
      const res=await raw(url);
      return text(await res.blob(),res.status,{'Content-Type':res.headers.get('Content-Type')});
    }
    let writes=Promise.resolve();
    return req=>{
      if (req.method!=='POST' || new Headers(req.headers).has('X-Up2k-Wark')) return handle(req);
      if(new URL(req.url).searchParams.has('srch')) return handle(req);
      const next=writes.then(()=>{
        invalidate();
        return handle(req);
      });
      writes=next.catch(()=>{});
      return next;
    };
  }
  globalThis.cmFilesystem=filesystem;
})();

if(typeof window==='undefined') return;

// Copyparty browser and editor
(() => {
  'use strict';
  // The same-origin editor frame delegates its reads/writes to this tab.
  if(window.top!==window) {
    const bridge=window.frameElement?.cmEditor;
    if(!bridge || document.documentElement.id!=='ht_md') return;
    navigator.serviceWorker.addEventListener('message',bridge.serve);
    window.cmModified=bridge.modified;
    window.cmFillEditor=()=>{
      document.getElementById('mt').value=bridge.value;
      document.title=bridge.name;
    };
    for(const ev of ['pointerdown','keydown','wheel']) addEventListener(ev,bridge.tick,{capture:true,passive:true});
    document.addEventListener('DOMContentLoaded',()=>{
      const exit=document.createElement('a');
      exit.href='#';
      exit.textContent='×';
      exit.title='Close';
      document.getElementById('mh').prepend(exit);
      exit.onclick=e=>{e.preventDefault();bridge.close();};
    });
    window.addEventListener('click',e=>{
      const a=e.target.closest('a[href]');
      if(e.defaultPrevented || !a || !a.closest('#mn') || a.origin!==location.origin) return;
      e.preventDefault();
      bridge.close(a.pathname);
    });
    return;
  }
  if (document.documentElement.id!=='ht_brw') return;
  const initialPath=location.pathname;
  let bootRoot;
  const sessions = new Map();
  const opening = new Map();
  const vaultControllers = new Map();
  const controller = new AbortController();
  const {signal} = controller;
  const policy=document.createElement('meta');
  policy.name='referrer';
  policy.content='no-referrer';
  document.head.append(policy);
  const dom = document.readyState==='loading'?new Promise(resolve=>document.addEventListener('DOMContentLoaded',resolve,{once:true})):Promise.resolve();
  const raw = (url,opts={})=>{
    if(opts.method==='PUT' || opts.headers?.Range) tick();
    return fetch(url,{...opts,signal:opts.signal||signal,cache:'no-store',referrerPolicy:'no-referrer',
      headers:{...opts.headers,'X-CM-Encrypted':'1'}});
  };
  const byId = id=>document.getElementById(id);
  let timer,locked=false;

  // Keep the real directory listing out of sight during first hydration.
  const style=document.createElement('style');
  style.textContent='html[data-cm-pending] body > :not(#modal):not(#toast) {visibility:hidden!important}';
  document.head.append(style);
  if (initialPath!=='/') document.documentElement.dataset.cmPending='';
  function lock() {
    if (locked) return;
    locked=true;
    controller.abort();
    sessions.clear();
    clearTimeout(timer);
    document.documentElement.dataset.cmPending='';
    location.replace('/');
  }
  function tick() {
    if (!sessions.size) return;
    clearTimeout(timer);
    timer=setTimeout(lock,600000);
  }
  for(const name of ['pointerdown','keydown','wheel']) window.addEventListener(name,tick,{capture:true,passive:true});
  window.addEventListener('pagehide',()=>{controller.abort();sessions.clear();clearTimeout(timer);});
  window.addEventListener('pageshow',e=>{ if(e.persisted && signal.aborted) location.reload(); });

  function password(root,error,creating=false) {
    const name=decodeURIComponent(root.split('/').at(-2));
    const msg=(error?esc(error)+'\n':'')+(creating?'Confirm password for “':'Password for “')+esc(name)+'”';
    return new Promise(resolve=>{
      // Copyparty retains the detached dialog and its callbacks until the
      // next modal. Clear the field on both OK and Cancel.
      let input;
      const capture=e=>{
        if(e.target.matches('#modali[data-cm-password]')) input=e.target;
      };
      document.addEventListener('focusin',capture);
      const finish=value=>{
        document.removeEventListener('focusin',capture);
        if(input) input.value='';
        input=null;
        resolve(value);
        resolve=null;
      };
      modal.confirm(msg+'<input type="password" id="modali" data-cm-password autocomplete="off" autofocus>',finish,()=>finish(null));
    });
  }
  async function unlock(root,signal) {
    await dom;
    const api=CmCrypto.client(root,signal,raw);
    let error='';
    for (;;) {
      const pass=await password(root,error);
      signal.throwIfAborted();
      if (pass===null) throw new DOMException('Canceled','AbortError');
      try {
        const keys=await api.open(pass);
        signal.throwIfAborted();
        if (!byId('cm-lock')) {
          const a=document.createElement('a');
          a.id='cm-lock';
          a.textContent='🔒';
          a.title='Lock all vaults and return to the root folder';
          a.href='#';
          a.onclick=e=>{e.preventDefault();lock();};
          byId('ops').insertBefore(a,byId('opdesc'));
        }
        return cmFilesystem(root,api,keys,raw,signal);
      } catch(err) {
        signal.throwIfAborted();
        error=err.message;
      }
    }
  }
  function open(root) {
    signal.throwIfAborted();
    if(sessions.has(root)) return sessions.get(root);
    if(!opening.has(root)) {
      const vault=new AbortController();
      vaultControllers.set(root,vault);
      const active=AbortSignal.any([signal,vault.signal]);
      opening.set(root,unlock(root,active).then(fs=>{
        active.throwIfAborted();
        sessions.set(root,fs);
        tick();
        return fs;
      }).finally(()=>{
        if(vaultControllers.get(root)!==vault) return;
        opening.delete(root);
        if(!sessions.has(root)) vaultControllers.delete(root);
      }));
    }
    return opening.get(root);
  }

  async function serve(e) {
    const req=e.data;
    const port=e.ports[0];
    if(e.source?.scriptURL!==workerURL) return;
    if(req?.type==='cm-removed') {
      const root=req.root;
      const inside=cmRoot(location.pathname)===root;
      await cmForget(root);
      vaultControllers.get(root)?.abort();
      vaultControllers.delete(root);
      opening.delete(root);
      sessions.delete(root);
      if(!sessions.size) {
        clearTimeout(timer);
        byId('cm-lock')?.remove();
      }
      if(inside) location.replace(root.slice(0,root.lastIndexOf('/',root.length-2)+1));
      return;
    }
    if(req?.type!=='cm-request'||!port) return;
    try {
      const url=new URL(req.url);
      if(!cmRoot(url.pathname)) await cmLoad();
      if(url.origin!==location.origin || !req.root || cmRoot(url.pathname)!==req.root) throw new Error('Invalid path');
      const q=url.searchParams;
      // A tab may still be controlled by the previous worker during update.
      if(req.method==='GET' && q.has('th') && url.pathname.endsWith('/')) {
        const icon=await raw(cmFolderIcon(req.root,q));
        port.postMessage({status:icon.status,body:await icon.blob(),headers:{'Content-Type':icon.headers.get('Content-Type')}});
        return;
      }
      const listing=req.method==='GET' && url.pathname.endsWith('/') && (q.has('ls') || q.has('tree'));
      const requested=listing && (new Headers(req.headers).get('X-CM-Open')==='1' ||
        (initialPath===url.pathname && location.pathname===url.pathname) ||
        (q.has('tree') && window.treectl?.nextdir===url.pathname));
      if(!sessions.has(req.root) && !requested) {
        port.postMessage({status:423,body:'Folder locked',headers:{}});
        return;
      }
      const fs=await open(req.root);
      const result=await fs(req);
      signal.throwIfAborted();
      port.postMessage(result,result.body instanceof ReadableStream?[result.body]:[]);
    } catch(err) {
      if(err.name==='AbortError') {
        port.postMessage({status:423,body:'Canceled',headers:{'X-CM-Cancelled':'1'}});
        return;
      }
      if(!locked && document.documentElement.hasAttribute('data-cm-pending') &&
          new URL(req.url).searchParams.has('ls') && !modal.busy)
        modal.alert(esc(err.message||'Could not read the file or folder'),lock);
      port.postMessage({status:409,body:esc(err.message||'Could not read the file or folder'),headers:{}});
    } finally {port.close();}
  }
  const sw=navigator.serviceWorker;
  // Capture the script URL synchronously, without Copyparty's cache buster.
  const script=new URL(document.currentScript.src);
  script.search=script.hash='';
  const workerURL=script.href;
  function installCreation() {
    const toolbar=byId('opa_mkd');
    const menu=byId('rnfo');
    const submit=document.querySelector?.('#op_mkdir input[type="submit"]');
    const buttons=[];
    let busy=false;
    const permissions=()=>document.body?.getAttribute('perms')?.split(' ') || [];
    function available() {
      return location.pathname.endsWith('/') && !cmRoot(location.pathname) &&
        permissions().includes('write');
    }
    function refresh() {
      const visible=available();
      for(const button of buttons) button.style.display=visible?'':'none';
    }
    async function create(e) {
      e.preventDefault();
      window.rcm?.hide?.(true);
      if(busy || !available()) return;
      const missing=['read','move'].filter(p=>!permissions().includes(p));
      if(missing.length) {
        modal.alert('Creating an encrypted folder here requires additional permissions: '+missing.join(', ')+'.');
        return;
      }
      busy=true;
      const parent=location.pathname;
      try {
        const field=document.querySelector('#op_mkdir input[name="name"]');
        const initial=e.currentTarget.id==='cm-new-vault-button' ? field?.value || '' : '';
        const input=await new Promise(resolve=>modal.prompt('New encrypted folder',initial,resolve));
        if(!input?.trim()) return;
        const name=input.trim().normalize('NFC');
        const path=parent+encodeURIComponent(name)+'/';
        const pass=await password(path,'');
        if(pass===null) return;
        if(!pass) throw new Error('Enter a password');
        const again=await password(path,'',true);
        if(again===null) return;
        if(again!==pass) throw new Error('Passwords do not match');
        if(parent!==location.pathname || !available()) throw new Error('The current folder changed');
        toast.inf(3,'Creating encrypted folder…');
        await CmCrypto.client(parent,signal,raw).createVault(name,pass);
        if(location.pathname===parent) {
          if(initial && field.value===initial) field.value='';
          treectl.goto();
        }
        toast.ok(4,'Encrypted folder created');
      } catch(err) {
        if(!signal.aborted) toast.err(8,esc(err.message));
      } finally {busy=false;}
    }
    if(toolbar?.after) {
      const action=document.createElement('a');
      action.id='cm-new-vault-toolbar';
      action.href='#';
      action.title='New encrypted folder';
      action.setAttribute('aria-label',action.title);
      action.textContent='🔐';
      action.onclick=create;
      toolbar.after(action);
      buttons.push(action);
    }
    if(menu?.after) {
      const item=document.createElement('a');
      item.id='cm-new-vault';
      item.href='#';
      item.textContent='new encrypted folder';
      item.onclick=create;
      menu.after(item);
      buttons.push(item);
    }
    if(submit) {
      const button=document.createElement('input');
      button.type='button';
      button.id='cm-new-vault-button';
      button.value='new encrypted folder';
      button.onclick=create;
      submit.after(' ',button);
      buttons.push(button);
    }
    refresh();
    return refresh;
  }

  // Keep Copyparty's native search and text viewer. Limit only the viewer's
  // responseText, never a download or the media player's Range requests.
  function installViews(transfer) {
    const refreshCreation=installCreation();
    const nativeApply=window.apply_perms;
    const button=byId('opa_srch');
    const controls=()=> {
      refreshCreation();
      const root=cmRoot(location.pathname);
      document.documentElement.toggleAttribute('data-cm-open',!!root && sessions.has(root));
      if(root && sessions.has(root)) {
        button.style.display='';
        button.title='Search this unlocked vault';
      } else button.removeAttribute('title');
    };
    style.textContent+=' html[data-cm-open] :is(#tsrch_tags,#tsrch_adv,#tsrch_utl) {display:none}';
    window.apply_perms=function(...args) {
      const value=nativeApply.apply(this,args);
      controls();
      return value;
    };
    controls();
    let owner=null;
    byId('op_search').addEventListener('input',()=>{owner=cmRoot(location.pathname);},true);
    window.XHR=class extends window.XHR {
      open(method,url,...args) {
        const u=new URL(url,location.href);
        this.cmPaste=null;
        // Copyparty appends an already encoded destination and an optional
        // abort key. Keep the path encoded, including literal %26 and %23.
        const paste=method==='POST' && u.origin===location.origin &&
          /^\?(copy|move)=(\/[^&]*)(?:&|$)/.exec(u.search);
        if(paste && cmRoot(u.pathname)!==cmRoot(paste[2])) {
          const target=paste[2], pos=target.lastIndexOf('/');
          this.cmPaste=()=>transfer([u.pathname],target.slice(0,pos+1),paste[1]==='move',
            {name:decodeURIComponent(target.slice(pos+1))});
        }
        if(method==='GET' && this.fname && this.url===url && u.origin===location.origin && cmRoot(u.pathname)) {
          u.searchParams.set('cm-text','');
          url=u.href;
          this.addEventListener('loadend',()=>{
            if(this.status===206) toast.inf(10,'Showing the first 2 MiB. Click the filename in the list to download the full file.');
          },{once:true});
        }
        if(method==='POST' && u.origin===location.origin && u.searchParams.has('srch')) {
          const root=cmRoot(location.pathname)||owner;
          if(root) {
            if(sw?.controller?.scriptURL!==workerURL) throw new Error('Lost connection to the folder');
            url=root+'?srch';
          }
        }
        super.open(method,url,...args);
        // Only native folder navigation and the explicit "+" in the tree
        // should prompt. Background ls, media and metadata probes stay locked.
        if(method==='GET' && u.origin===location.origin && u.pathname.endsWith('/') &&
           ((u.searchParams.has('ls') && (this.hpush || this.back)) ||
            (u.searchParams.get('tree')==='.' && this.top==='.')))
          this.setRequestHeader('X-CM-Open','1');
        if(method==='GET' && (u.searchParams.has('ls') || u.searchParams.has('tree')))
          this.addEventListener('load',e=>{
            if(this.status!==423 || !this.getResponseHeader('X-CM-Cancelled')) return;
            e.stopImmediatePropagation();
            if(treectl.nextdir===u.pathname) treectl.nextdir=null;
            for(const id of ['dlt_f','dlt_t']) byId(id)?.remove();
            for(const a of document.querySelectorAll('#treeul a.ld')) a.classList.remove('ld');
          },{once:true});
      }
      send(body) {
        if(!this.cmPaste) return super.send(body);
        // Complete Copyparty's paste callback locally. Never send a virtual
        // destination or plaintext source path to the server's copy API.
        const paste=this.cmPaste;
        this.cmPaste=()=>{throw new Error('Transfer already started');};
        Promise.resolve().then(paste).then(
          ()=>this.onload.call({status:201,responseText:'Created'}),
          err=>this.onload.call({status:409,responseText:esc(err.message||'Could not transfer the file')}));
      }
    };
  }

  // A drag is owned by this tab. Never interpret external URLs or uploads
  // from the desktop as file manager commands.
  function installDrag() {
    const {check}=CmCrypto;
    const fileLink='#files tbody td:nth-child(2) a[id^="f-"], #ggrid a[ref]';
    const folderLink='#treeul li>a+a, #path a[href], '+fileLink;
    let drag,highlight;
    style.textContent+=' .cm-drop {outline:2px solid currentColor;outline-offset:2px}';
    function mark(a) {
      if(highlight===a) return;
      highlight?.classList.remove('cm-drop');
      highlight=a;
      a?.classList.add('cm-drop');
    }
    function source(e) {
      const a=e.target.closest(fileLink);
      if(a && a.origin===location.origin && !a.pathname.endsWith('/') && !a.hash) return a;
    }
    function destination(e) {
      const a=e.target.closest(folderLink) || e.target.closest('#files tbody tr')?.querySelector('td:nth-child(2) a:last-child');
      if(a && a.origin===location.origin && a.pathname.endsWith('/') && !a.hash) return a;
    }
    window.addEventListener('mousedown',e=>{
      if(e.button===0 && e.target.closest('#ggrid') && source(e)) e.stopImmediatePropagation();
    },true);
    window.addEventListener('dragstart',e=>{
      const a=source(e);
      if(!a || !e.dataTransfer) return;
      e.stopImmediatePropagation();
      const sel=msel.getsel();
      if(sel.some(f=>f.vp===a.pathname) && sel.some(f=>f.isd)) {
        e.preventDefault();
        return toast.err(5,'Select files only');
      }
      drag=sel.some(f=>f.vp===a.pathname)?sel.map(f=>f.vp):[a.pathname];
      e.dataTransfer.clearData();
      e.dataTransfer.setData('application/x-copyparty-files','1');
      e.dataTransfer.effectAllowed='copyMove';
    },true);
    function end() {drag=null;mark(null);}
    window.addEventListener('dragend',end,true);
    for(const name of ['dragenter','dragover','dragleave','drop']) window.addEventListener(name,e=>{
      if(!drag) return;
      e.stopImmediatePropagation();
      e.preventDefault();
      const a=destination(e);
      if(name==='dragleave') {mark(null);return;}
      if(name!=='drop') {
        mark(a);
        e.dataTransfer.dropEffect=a?(e.shiftKey?'move':'copy'):'none';
        return;
      }
      const files=drag;
      end();
      if(a) transfer(files,a.pathname,e.shiftKey).catch(err=>toast.err(0,esc(err.message)));
    },true);

    async function folder(dir) {
      // The ordinary listing goes through discovery first. A previously
      // unopened vault must be unlocked before the first byte is written.
      check(sw.controller?.scriptURL===workerURL,'Lost connection to the folder');
      const res=await fetch(dir+'?ls&dots',{signal,redirect:'error',cache:'no-store',headers:{'X-CM-Open':'1'}});
      check(res.ok,'Folder unavailable (HTTP '+res.status+')');
      const listing=await res.json();
      await cmLoad();
      check(!cmVault(listing) || cmRoot(dir),'Open the vault first');
      return {root:cmRoot(dir),listing};
    }
    async function transfer(files,dir,move,paste) {
      const dest=new URL(dir,location.href);
      check(dest.origin===location.origin && dest.pathname===dir && dir.endsWith('/'),'Invalid destination path');
      check(files.every(path=>!path.endsWith('/')),'Only files can be transferred between vaults and ordinary folders');
      const dst=await folder(dir);
      const items=files.map(path=>{
        const src=new URL(path,location.href);
        check(src.origin===location.origin && src.pathname===path && !path.endsWith('/'),'Invalid path');
        const name=paste?paste.name:decodeURIComponent(path.split('/').pop());
        check(name && name!=='.' && name!=='..' && !/[\0-\x1f/\\]/.test(name),'Invalid name');
        const root=cmRoot(path);
        check(![...dst.listing.files,...dst.listing.dirs].some(row=>
          decodeURIComponent(row.href.split('?')[0].replace(/\/$/,'').split('/').pop())===name),'This name is already in use');
        return {path,name,root};
      });
      const exporting=!dst.root && items.some(item=>item.root);
      if(exporting || (move && !paste)) {
        const verb=move?'Move':'Copy';
        const msg=verb+' '+(files.length===1?'“'+esc(items[0].name)+'”':files.length+' files')+
          ' to “'+esc(decodeURIComponent(dir))+'”?'+(exporting?'\nThe server will store the files without encryption.':'')+
          (move && items.some(item=>item.root!==dst.root)?'\nEach original will be deleted after its copy is saved.':'');
        if(!await new Promise(resolve=>modal.confirm(msg,()=>resolve(true),()=>resolve(false)))) {
          if(paste) throw new Error('Canceled');
          return;
        }
      }
      let done=0;
      try {
        for(const {path,name,root} of items) {
          const label=(done+1)+' / '+items.length+' · '+esc(name);
          toast.inf(0,label);
          let last=-1;
          const progress=(sent,total)=>{
            const pct=Math.floor(100*sent/Math.max(total,1));
            if(pct===last) return;
            last=pct;
            toast.inf(0,label+' · '+(sent===total?'Verifying…':pct+'%'));
          };
          const target=dir+encodeURIComponent(name);
          if(root===dst.root) {
            // Copyparty implements ordinary folder transfers server-side.
            const url=location.origin+path+(move?'?move=':'?copy=')+target;
            const result=root ? await (await open(root))({url,method:'POST'})
              : await fetch(url,{method:'POST',signal,redirect:'error'});
            check(result.status===201,'Could not transfer the file');
          } else {
            const res=await fetch(path,{signal,cache:'no-store',redirect:'error'});
            try {
              const size=Number(res.headers.get('Content-Length'));
              const modified=res.headers.get('Last-Modified');
              check(res.status===200 && res.headers.has('Content-Length') && Number.isSafeInteger(size) && size>=0,
                'Could not verify the file size');
              const source={size,progress,stream:()=>res.body};
              if(dst.root) {
                const fs=await open(dst.root);
                const saved=await fs({url:location.origin+target,method:'POST',importFile:source});
                check(saved.status===201,'Could not save the encrypted file');
              } else await CmCrypto.client(dir,signal,raw).putNew(name,source);
              if(move) {
                const head=await fetch(path,{signal,method:'HEAD',cache:'no-store',redirect:'error'});
                check(head.ok && modified && head.headers.get('Last-Modified')===modified &&
                  head.headers.get('Content-Length')===String(size),'Copy saved. The source changed and was left in place.');
                const removed=await fetch(path+'?delete',{method:'POST',signal,redirect:'error',
                  headers:{'If-Unmodified-Since':modified,'X-CM-Size':String(size)}});
                check(removed.ok,'Copy saved. Could not delete the original.');
              }
            } finally {await res.body?.cancel().catch(()=>{});}
          }
          done++;
        }
        if(!paste) toast.ok(5,(move?'Files moved — ':'Files copied — ')+done);
      } finally {if(done && !paste) treectl.goto();}
    }
    return transfer;
  }

  async function start() {
    if (!sw || !crypto.subtle) throw new Error('Open Copyparty over HTTPS or localhost in a browser that supports service workers.');
    sw.addEventListener('message',serve);
    const previous=await sw.getRegistration('/');
    const legacy=['/cm-worker.js','/cryptomator.js'].map(path=>new URL(path,location.href).href);
    if(previous?.active && ![workerURL,...legacy].includes(previous.active.scriptURL))
      throw new Error('Another service worker already controls this site');
    try {
      await sw.register(workerURL,{scope:'/',updateViaCache:'none'});
    } catch(err) {
      if(err.name==='SecurityError' && script.origin===location.origin && script.pathname.lastIndexOf('/')>0)
        throw new Error('For site-wide access, set the Service-Worker-Allowed: / response header on '+script.pathname+' only, or serve the plugin at /cryptomator.js and update --js-browser. '+err.message);
      throw err;
    }
    await sw.ready;
    if(!sw.controller || (sw.controller.scriptURL!==workerURL && legacy.includes(sw.controller.scriptURL))) await new Promise((resolve,reject)=>{
      const changed=()=>{clearTimeout(timer);resolve();};
      const timer=setTimeout(()=>{
        sw.removeEventListener('controllerchange',changed);
        reject(new Error('Reload the page to activate the plugin'));
      },15000);
      sw.addEventListener('controllerchange',changed,{once:true});
    });
    if (sw.controller.scriptURL!==workerURL)
      throw new Error('Another service worker already controls this page');
    await dom;
    await cmLoad();
    bootRoot=cmRoot(location.pathname);
    if (!bootRoot && location.pathname!=='/' && location.pathname.endsWith('/')) {
      const initial = window.treectl.lsc || window.ls0;
      const candidate=initial || await raw(location.pathname+'?ls').then(r=>r.ok?r.json():null);
      if(cmVault(candidate)) {
        bootRoot=location.pathname;
        document.documentElement.dataset.cmPending='';
        await cmRemember(bootRoot);
        const channel=new MessageChannel();
        await new Promise(resolve=>{
          channel.port1.onmessage=resolve;
          sw.controller.postMessage({type:'cm-sync'},[channel.port2]);
        });
        channel.port1.close();
      }
    }
    const transfer=installDrag();
    installViews(transfer);
    const checkIndex=treectl.chk_index_html;
    treectl.chk_index_html=function(path,...args){
      if(cmRoot(path)) return false;
      return checkIndex.call(this,path,...args);
    };
    if (!bootRoot) {
      delete document.documentElement.dataset.cmPending;
      return;
    }
    document.documentElement.dataset.cmPending='';
    await open(bootRoot);
    const query=new URLSearchParams(location.search);
    let pendingFile;
    if (!location.pathname.endsWith('/')) {
      const path=location.pathname;
      history.replaceState(null,'',path.slice(0,path.lastIndexOf('/')+1));
      if (path!==bootRoot.slice(0,-1)) pendingFile=path;
      else history.replaceState(null,'',bootRoot);
    }
    const url=location.pathname;
    // Use the same path as the regular folder browser, including the real tree.
    byId('treeul').replaceChildren();
    window.treectl.ls_cb=()=>{
      delete document.documentElement.dataset.cmPending;
      if (!pendingFile && query.has('doc')) {
        const name=query.get('doc');
        if (name && !name.includes('/')) showfile.show(url+encodeURIComponent(name),true);
      }
      if (pendingFile) {
        if(query.has('edit') || query.has('v')) editFile(pendingFile,query.has('edit')).catch(err=>toast.err(8,esc(err.message)));
        else download(pendingFile);
      }
    };
    window.treectl.goto(url,false);
  }
  const started=start().catch(async err=>{
    await dom;
    if(!bootRoot) delete document.documentElement.dataset.cmPending;
    if(err.name==='AbortError') {if(bootRoot && !signal.aborted) lock();return false;}
    if (!locked) modal.alert(esc(err.message),()=>{if(bootRoot) lock();});
    return false;
  });

  async function editFile(path,edit=true) {
    if(!edit) return showfile.show(path);
    const file=await fetch(path);
    if(!file.ok) throw new Error('Could not open the file');
    if(Number(file.headers.get('Content-Length'))>2*1024*1024) {
      await file.body.cancel();
      throw new Error('The editor supports files up to 2 MiB');
    }
    const blob=await file.blob();
    if(blob.size>2*1024*1024) throw new Error('The editor supports files up to 2 MiB');
    const value=new TextDecoder('utf-8',{fatal:true}).decode(await blob.arrayBuffer());
    const frame=document.createElement('iframe');
    const name=decodeURIComponent(path.split('/').pop());
    frame.title=name;
    frame.style.cssText='position:fixed;inset:0;width:100%;height:100%;border:0;background:Canvas;z-index:2147483647';
    frame.cmEditor={name,value,modified:Number(file.headers.get('X-Lastmod3')),serve,tick,
      close(target) {
        const w=frame.contentWindow;
        if (edit && w.dom_src && w.dom_src.value!==w.server_md && !confirm('Close without saving?')) return;
        frame.remove();
        if(target?.endsWith('/')) {
          thegrid.setvis(true);
          treectl.goto(target,true);
        } else if(showfile.active()) showfile.show(path,true);
        else treectl.goto();
      }
    };
    frame.src=path+'?cm-edit';
    document.body.append(frame);
    frame.focus();
  }

  // Give the browser a one-time same-origin URL backed by the transferred
  // stream. No blob() or object URL for full files or archives.
  async function save(stream,name) {
    const channel=new MessageChannel();
    const frame=document.createElement('iframe');
    const {readable,writable}=new TransformStream();
    try {
      const url=await new Promise((resolve,reject)=>{
        const timeout=setTimeout(()=>reject(new Error('Could not start the download')),5000);
        channel.port1.onmessage=e=>{clearTimeout(timeout);resolve(e.data);};
        sw.controller.postMessage({type:'cm-download',stream:readable,name},[channel.port2,readable]);
      });
      // Chromium may bypass the worker for a[download]. Keep the frame alive
      // until the browser consumes the stream or cancels the download.
      frame.hidden=true;
      frame.src=url;
      document.body.append(frame);
      await stream.pipeTo(writable,{signal});
    } finally {
      channel.port1.close();
      frame.remove();
      await stream.cancel().catch(()=>{});
    }
  }
  async function download(path) {
    try {
      const res=await fetch(path);
      if(!res.ok) throw new Error(await res.text());
      await save(res.body,decodeURIComponent(new URL(path,location.href).pathname.split('/').pop()));
    } catch(err) {toast.err(8,esc(err.message));}
  }
  async function archive(path,selection,q) {
    try {
      const fs=await open(cmRoot(path));
      if(q.get('tar')==='xz') throw new Error('Choose ZIP, TAR, PAX or TGZ');
      const ext=q.has('zip')?'zip':q.get('tar')==='gz'?'tar.gz':'tar';
      const result=await fs({url:new URL(path+'?'+q,location.origin).href,method:'GET',selection});
      await save(result.body,decodeURIComponent(path.split('/').at(-2))+'.'+ext);
    } catch(err) {toast.err(8,esc(err.message));}
  }
  window.addEventListener('click',e=>{
    const a=e.target.closest('a[href]');
    if(!a || a.origin!==location.origin || !cmRoot(a.pathname) || e.defaultPrevented) return;
    if(sw?.controller?.scriptURL!==workerURL) {
      e.preventDefault();
      e.stopImmediatePropagation();
      started.then(()=>{ if(sw?.controller?.scriptURL===workerURL) a.click(); });
      return;
    }
    const q=new URL(a.href).searchParams;
    if(a.id==='selzip' || q.has('zip') || q.has('tar')) {
      e.preventDefault();
      e.stopImmediatePropagation();
      const names=a.id==='selzip' ? msel.getsel().map(r=>decodeURIComponent(r.vp.replace(/\/$/,'').split('/').pop())) : null;
      if(!names || names.length) archive(a.pathname,names,names?new URLSearchParams(a.getAttribute('fmt')||'zip'):q);
    }
  },true);
  // Copyparty handles folders, selection, media, and text before the default navigation.
  window.addEventListener('click',e=>{
    if(e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey) return;
    const a=e.target.closest('a[href]');
    if (!a || a.protocol==='blob:' || a.origin!==location.origin || !cmRoot(a.pathname)) return;
    if(a.pathname.endsWith('/') || a.getAttribute('href').startsWith('#')) return;
    e.preventDefault();
    const query=new URL(a.href).searchParams;
    if(query.has('edit') || query.has('v')) editFile(a.pathname,query.has('edit')).catch(err=>toast.err(8,esc(err.message)));
    else download(a.href);
  });
  document.addEventListener('submit',async e=>{
    const root=cmRoot(location.pathname);
    if (!root || e.defaultPrevented) return;
    e.preventDefault();
    const fd=new FormData(e.target);
    try {
      await started;
      if (sw?.controller?.scriptURL!==workerURL) throw new Error('Lost connection to the folder');
      if(fd.get('act')==='bput') {
        const fs=await open(root);
        await fs({url:location.href,method:'POST',formData:fd});
        treectl.goto();
        return;
      }
      const res=await fetch(location.pathname,{method:'POST',body:fd});
      if(!res.ok) throw new Error(await res.text());
      if(fd.get('act')==='new_md') await editFile(location.pathname+encodeURIComponent(fd.get('name')));
      else treectl.goto();
    } catch(err) {toast.err(6,esc(err.message));}
  });
})();
})();

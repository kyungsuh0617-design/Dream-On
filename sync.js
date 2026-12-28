// 드림 온: Google 로그인과 계정 동기화 (Firebase Authentication + Cloud Firestore)
//
// 모든 기록은 내 계정(Firestore `users/내 uid` 문서)에 저장된다. 잠금은 항목별로 고른다.
// 두 기기에서 따로 고친 기록은 마지막으로 맞춘 기록(base)을 기준으로 항목마다 합친다.
//   - 일정, 할 일, 타임테이블, 메모장 등: 그대로 저장
//   - 포트폴리오(S.port), 성적(S.school, S.mock, S.whole=전교 석차): 각각 잠금을 켜거나 끌 수 있다.
//     잠근 항목은 동기화 비밀번호로 이 기기 안에서 암호화(PBKDF2 + AES-GCM)한 뒤 한 덩어리로 저장한다.
//     Firebase 프로젝트 주인도 내용을 볼 수 없다. 비밀번호는 어디에도 저장하거나 보내지 않는다.
//     잠그지 않은 항목은 다른 기록처럼 그대로 저장한다.
//
// firebase-config.js 에 설정이 없으면 아무것도 하지 않는다.
const cfg = window.DREAMON_FIREBASE;
const V = '13.5.1';
const ITER = 600000;            // PBKDF2 반복 횟수
const MAX = 900000;             // Firestore 문서 한도(1MiB)보다 여유 있게
const GRADES = ['school', 'mock', 'whole'];
const DEV_KEY = 'dreamon.device', REV_KEY = 'dreamon.rev', SYNC_KEY = 'dreamon.synced', UID_KEY = 'dreamon.uid', KEY_PREFIX = 'dreamon.key.';
const NONE = { port: false, grades: false };

const ls = {
  get: k => { try { return localStorage.getItem(k) } catch (e) { return null } },
  set: (k, v) => { try { localStorage.setItem(k, String(v)) } catch (e) {} },
  del: k => { try { localStorage.removeItem(k) } catch (e) {} },
};
const num = k => +(ls.get(k) || 0);
const device = ls.get(DEV_KEY) || (() => { const d = Math.random().toString(36).slice(2, 10); ls.set(DEV_KEY, d); return d })();
const App = () => window.DreamOn;
const anyLock = l => !!(l && (l.port || l.grades));

// lock: 지금 계정의 잠금 상태 {port, grades} / pend: 비밀번호를 정한 뒤 적용할 잠금 선택
const state = { ready: false, user: null, status: '', at: 0, err: '', busy: false, conflict: null, needPass: '', passMode: '', passErr: '', lock: { ...NONE }, locked: false, pend: null };
const set = o => { Object.assign(state, o); if ('lock' in o) state.locked = anyLock(state.lock); App()?.redraw?.() };

const ERR = {
  'auth/unauthorized-domain': '이 주소는 아직 로그인이 허용되지 않았어요. Firebase 설정의 "승인된 도메인"에 이 주소를 추가해 주세요.',
  'auth/network-request-failed': '인터넷 연결을 확인해 주세요.',
  'auth/too-many-requests': '시도가 너무 많아요. 잠시 뒤에 다시 해 주세요.',
  'auth/operation-not-allowed': 'Firebase 설정에서 Google 로그인이 켜져 있지 않아요.',
  'permission-denied': '계정 저장소에 접근할 권한이 없어요. Firestore 보안 규칙을 확인해 주세요.',
};
const msg = e => ERR[e?.code] || '문제가 생겼어요. 잠시 뒤에 다시 해 주세요.';

// ---------- 암호화 ----------
const te = new TextEncoder(), td = new TextDecoder();
const b64 = u => { let s = ''; const a = new Uint8Array(u); for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000)); return btoa(s) };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(pass, salt) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function open(key, box) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, key, unb64(box.ct));
  return JSON.parse(td.decode(pt));
}

// ---------- 시작 ----------
if (cfg && cfg.apiKey) {
  window.DreamOnSync = { state, push() {}, login() {}, logout() {}, resolve() {}, setPass() {}, unlock() {}, reset() {}, changePass() {}, cancelPass() {}, passErr() {}, choose() {}, setLock() {} };
  App()?.redraw?.();
  try { await start() } catch (e) { console.error(e); set({ ready: true, err: '로그인 기능을 불러오지 못했어요. 인터넷 연결을 확인해 주세요.' }) }
}

async function start() {
  const base = `https://www.gstatic.com/firebasejs/${V}/`;
  const [{ initializeApp }, A, F] = await Promise.all([
    import(base + 'firebase-app.js'), import(base + 'firebase-auth.js'), import(base + 'firebase-firestore.js')]);
  const app = initializeApp(cfg);
  const auth = A.getAuth(app);
  const db = F.getFirestore(app);
  let ref = null, uid = '', key = null, salt = null, cloud = null, unsub = null, timer = 0, writing = false, again = false;

  const when = ms => ms ? new Date(ms).toLocaleString('ko-KR', { month: 'long', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : '';
  const shared = S => { const o = { ...S }; delete o.port; GRADES.forEach(k => delete o[k]); return o };
  const J = v => JSON.stringify(v ?? []);
  // 계정 문서의 잠금 상태 (예전 형식: kdf 가 있으면 둘 다 잠금)
  const lockOf = c => c.lockSel ? { port: !!c.lockSel.port, grades: !!c.lockSel.grades } : c.kdf ? { port: true, grades: true } : { ...NONE };
  // sec = { port?, school?, mock? } : 계정에 있는 포트폴리오와 성적
  const sameAs = (S, plain, sec) => JSON.stringify(shared(S)) === JSON.stringify(plain)
    && ['port', ...GRADES].every(k => !(k in sec) || J(S[k]) === J(sec[k]));
  async function secOf(c) {
    const o = {};
    if (c.portData) o.port = JSON.parse(c.portData);
    if (c.gradeData) Object.assign(o, JSON.parse(c.gradeData));
    if (c.kdf && c.port) { const b = await open(key, c.port); Object.assign(o, Array.isArray(b) ? { port: b } : b) }
    return o;
  }

  // ---------- 항목마다 합치기 ----------
  // base: 이 기기가 마지막으로 계정과 맞춘 기록. 이걸 기준으로 어느 쪽에서 무엇을 바꾸고 지웠는지 알아낸다.
  const BASE_KEY = () => 'dreamon.base.' + uid;
  const saveBase = S => { try { localStorage.setItem(BASE_KEY(), JSON.stringify(S)) } catch (e) {} };
  const loadBase = () => { try { return JSON.parse(localStorage.getItem(BASE_KEY()) || 'null') } catch (e) { return null } };
  const idOf = x => x && typeof x === 'object' && !Array.isArray(x) ? (x.id ?? x.k) : undefined;
  const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
  const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  // b: 기준, l: 이 기기, c: 계정. pref: 양쪽이 같은 걸 다르게 고쳤을 때 이기는 쪽('l' | 'c')
  function m3(b, l, c, pref) {
    if (eq(l, c)) return l;
    if (b !== undefined && eq(l, b)) return c;
    if (b !== undefined && eq(c, b)) return l;
    if (Array.isArray(l) && Array.isArray(c)) {
      const all = [...(Array.isArray(b) ? b : []), ...l, ...c];
      if (all.length && all.every(x => idOf(x) !== undefined)) {
        const B = new Map((Array.isArray(b) ? b : []).map(x => [idOf(x), x])), Lm = new Map(l.map(x => [idOf(x), x])), Cm = new Map(c.map(x => [idOf(x), x]));
        const out = [], seen = new Set();
        const one = id => {
          if (seen.has(id)) return; seen.add(id);
          const bx = B.get(id), lx = Lm.get(id), cx = Cm.get(id);
          if (lx !== undefined && cx !== undefined) out.push(m3(bx, lx, cx, pref));
          else if (lx !== undefined) { if (bx === undefined || !eq(lx, bx)) out.push(lx) }   // 계정에서 지웠는데 이 기기에서 안 고쳤으면 지운다
          else if (cx !== undefined) { if (bx === undefined || !eq(cx, bx)) out.push(cx) }
        };
        l.forEach(x => one(idOf(x))); c.forEach(x => one(idOf(x)));
        return out;
      }
    }
    if (isObj(l) && isObj(c)) {
      const o = {}, bb = isObj(b) ? b : {};
      new Set([...Object.keys(l), ...Object.keys(c)]).forEach(k => {
        const bv = isObj(b) ? bb[k] : undefined, lv = l[k], cv = c[k];
        if (lv === undefined) { if (bv === undefined || !eq(cv, bv)) o[k] = cv }
        else if (cv === undefined) { if (bv === undefined || !eq(lv, bv)) o[k] = lv }
        else o[k] = m3(bv, lv, cv, pref);
      });
      return o;
    }
    return pref === 'l' ? l : c;
  }
  const full = (plain, sec, L) => { const o = { ...plain, port: 'port' in sec ? sec.port : (L.port || []) }; GRADES.forEach(k => o[k] = k in sec ? sec[k] : (L[k] || [])); return o };
  // 이 기기에 안 올린 변경이 있을 때 계정 기록과 합친다
  async function mergeIn(plain, sec, rev) {
    const L = App().get(), C = full(plain, sec, L), base = loadBase();
    const M = m3(base ?? undefined, L, C, num(REV_KEY) > rev ? 'l' : 'c');
    M.sample = false;
    App().put(M);
    saveBase(C); ls.set(SYNC_KEY, rev); ls.set(REV_KEY, Date.now());
    set({ conflict: null });
    await write();
  }

  const saveKey = async () => ls.set(KEY_PREFIX + uid, JSON.stringify({ salt: b64(salt), k: b64(await crypto.subtle.exportKey('raw', key)) }));
  async function loadKey(saltB64) {
    try {
      const o = JSON.parse(ls.get(KEY_PREFIX + uid) || 'null');
      if (!o || o.salt !== saltB64) return false;
      key = await crypto.subtle.importKey('raw', unb64(o.k), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
      salt = unb64(o.salt); return true;
    } catch (e) { return false }
  }
  const dropKey = () => { key = null; salt = null; ls.del(KEY_PREFIX + uid) };

  async function write() {
    if (!ref || state.conflict || state.needPass) return;
    if (writing) { again = true; return }
    writing = true;
    // 올리기 전에 계정을 한 번 더 본다. 그사이 다른 기기가 저장했으면 덮어쓰지 않고 먼저 합친다
    try {
      const cur = await F.getDoc(ref);
      const c = cur.exists() ? cur.data() : null;
      if (c && c.data && c.device !== device && c.rev > num(SYNC_KEY) && !(c.kdf && (!key || c.kdf.salt !== b64(salt)))) {
        writing = false; again = false;
        return mergeIn(JSON.parse(c.data), await secOf(c), c.rev);
      }
    } catch (e) { console.error(e) }
    try {
      const S = App().get(), L = anyLock(state.lock) && key ? state.lock : NONE;
      const doc = { app: 'dream-on', format: 3, lock: anyLock(L), lockSel: { ...L }, data: JSON.stringify(shared(S)), rev: num(REV_KEY) || Date.now(), device, updatedAt: F.serverTimestamp() };
      const box = {};
      if (L.port) box.port = S.port || []; else doc.portData = JSON.stringify(S.port || []);
      if (L.grades) GRADES.forEach(k => box[k] = S[k] || []); else doc.gradeData = JSON.stringify(Object.fromEntries(GRADES.map(k => [k, S[k] || []])));
      if (anyLock(L)) { doc.port = await seal(key, box); doc.kdf = { salt: b64(salt), iter: ITER } }
      const size = doc.data.length + (doc.portData || '').length + (doc.gradeData || '').length + (doc.port?.ct.length || 0);
      if (size > MAX) { writing = false; return set({ status: 'error', err: '기록이 너무 많아 계정에 저장할 수 없어요. 마이페이지 → 데이터와 보안에서 파일로 받아 두세요.' }) }
      set({ status: navigator.onLine ? 'saving' : 'offline' });
      await F.setDoc(ref, doc);
      ls.set(SYNC_KEY, doc.rev); saveBase(S);
      set({ status: 'synced', at: Date.now(), err: '' });
    } catch (e) { console.error(e); set({ status: 'error', err: msg(e) }) }
    writing = false;
    if (again) { again = false; write() }
  }
  const push = () => { if (!ref || state.conflict || state.needPass) return; clearTimeout(timer); set({ status: navigator.onLine ? 'saving' : 'offline' }); timer = setTimeout(write, 1200) };

  // 계정 기록으로 바꾼다. 계정에 없는 항목(예전 형식)은 이 기기 것을 그대로 둔다
  function useCloud(plain, sec, rev, dropSampleGrades = false) {
    const L = App().get();
    const next = { ...plain, port: 'port' in sec ? sec.port : (L.port || []) };
    GRADES.forEach(k => next[k] = k in sec ? sec[k] : dropSampleGrades ? [] : (L[k] || []));
    App().put(next);
    ls.set(REV_KEY, rev); ls.set(SYNC_KEY, rev); saveBase(next);
    set({ conflict: null, status: 'synced', at: Date.now(), err: '' });
  }

  async function merge(c) {
    const plain = JSON.parse(c.data), sec = await secOf(c);
    const L = App().get();
    const localEdited = num(REV_KEY) > num(SYNC_KEY);
    set({ lock: lockOf(c) });
    if (sameAs(L, plain, sec)) { ls.set(SYNC_KEY, c.rev); saveBase(L); set({ status: 'synced', at: Date.now() }) }
    else if (L.sample || !localEdited) useCloud(plain, sec, c.rev, !!L.sample); // 이 기기가 예시 기록이면 예시 성적은 지운다
    else await mergeIn(plain, sec, c.rev);                                       // 양쪽에서 고친 건 항목마다 합친다
    listen();
  }

  function listen() {
    unsub?.();
    unsub = F.onSnapshot(ref, async snap => {
      if (!snap.exists() || snap.metadata.hasPendingWrites || state.conflict || state.needPass) return;
      const c = snap.data(), was = state.locked;
      if (c.kdf && (!key || c.kdf.salt !== b64(salt))) {
        if (!(await loadKey(c.kdf.salt))) {
          key = null; cloud = c;
          return set({ needPass: 'unlock', passMode: '', lock: lockOf(c), passErr: was ? '다른 기기에서 동기화 비밀번호를 바꿨어요. 새 비밀번호를 입력해 주세요.' : '다른 기기에서 잠금을 켰어요. 동기화 비밀번호를 입력해 주세요.' });
        }
      }
      if (!c.kdf && key) { dropKey(); App().toast('다른 기기에서 잠금을 모두 껐어요.') }
      set({ lock: lockOf(c) });
      // 다른 기기에서 더 새로 저장했으면 받아 온다. 이 기기에 아직 안 올린 변경이 있으면 항목마다 합친다
      if (c.device !== device && c.rev > num(SYNC_KEY)) {
        try {
          const plain = JSON.parse(c.data), sec = await secOf(c);
          if (num(REV_KEY) <= num(SYNC_KEY)) useCloud(plain, sec, c.rev); else { clearTimeout(timer); await mergeIn(plain, sec, c.rev) }
        } catch (e) { console.error(e) }
      }
    }, e => { console.error(e); set({ status: 'error', err: msg(e) }) });
  }

  async function connect(user) {
    uid = user.uid; ref = F.doc(db, 'users', uid); key = null; salt = null;
    set({ user: { name: user.displayName, email: user.email }, status: 'loading', err: '', busy: false, needPass: '', passMode: '', passErr: '', conflict: null, pend: null });
    ls.set(UID_KEY + '.prev', ls.get(UID_KEY) || '');
    if (ls.get(UID_KEY) !== uid) ls.set(SYNC_KEY, 0);
    ls.set(UID_KEY, uid);
    let snap;
    try { snap = await F.getDoc(ref) } catch (e) { console.error(e); return set({ status: 'error', err: msg(e) }) }
    cloud = snap.exists() ? snap.data() : null;
    if (!cloud || !cloud.format || cloud.format < 2) return set({ needPass: 'choose', passMode: '', status: '', lock: { ...NONE }, fresh: !cloud });   // fresh: 이 계정을 처음 만든 것   // 처음: 잠글 항목 고르기
    set({ lock: lockOf(cloud) });
    if (!cloud.kdf) return merge(cloud);                                                  // 잠금 없이 쓰는 계정
    if (await loadKey(cloud.kdf.salt)) {
      try { return await merge(cloud) } catch (e) { dropKey() }                           // 저장된 열쇠가 안 맞으면 다시 묻는다
    }
    set({ needPass: 'unlock', passMode: '', status: '' });
  }

  A.onAuthStateChanged(auth, user => {
    if (user) connect(user);
    else { unsub?.(); unsub = null; ref = null; key = null; cloud = null; set({ user: null, fresh: false, status: '', conflict: null, busy: false, needPass: '', passMode: '', passErr: '', lock: { ...NONE }, pend: null }) }
  });
  A.getRedirectResult(auth).catch(e => set({ err: msg(e) }));
  addEventListener('online', () => { if (ref && state.status === 'offline') write() });
  addEventListener('offline', () => { if (ref && state.status === 'saving') set({ status: 'offline' }) });

  const names = l => l.port && l.grades ? '포트폴리오와 성적을' : l.port ? '포트폴리오를' : '성적을';

  Object.assign(window.DreamOnSync, {
    push,
    passErr: m => set({ passErr: m }),
    async login() {
      if (state.busy) return;
      set({ busy: true, err: '' });
      const p = new A.GoogleAuthProvider();
      p.setCustomParameters({ prompt: 'select_account' });
      try { await A.signInWithPopup(auth, p) }
      catch (e) {
        if (['auth/popup-blocked', 'auth/operation-not-supported-in-this-environment', 'auth/cancelled-popup-request'].includes(e.code)) {
          try { return await A.signInWithRedirect(auth, p) } catch (e2) { e = e2 }
        }
        set({ busy: false, err: e.code === 'auth/popup-closed-by-user' ? '' : msg(e) });
      }
    },
    async logout() {
      clearTimeout(timer);
      if (state.status === 'saving') await write();
      ls.del(KEY_PREFIX + uid);
      await A.signOut(auth);
      App().toast('로그아웃했어요. 이 기기의 기록은 남아 있어요.');
    },
    async resolve(which) {
      const c = state.conflict; if (!c) return;
      if (which === 'cloud') { useCloud(c.plain, c.sec, c.rev); return }
      set({ conflict: null }); ls.set(REV_KEY, Date.now()); await write();
    },
    // 처음 로그인: 잠글 항목 {port, grades} 를 고른다. 하나라도 고르면 비밀번호를 정한다
    async choose(sel) {
      sel = { port: !!sel?.port, grades: !!sel?.grades };
      if (anyLock(sel)) return set({ needPass: 'create', passMode: '', passErr: '', pend: sel });
      dropKey();
      set({ needPass: '', passMode: '', lock: sel, pend: null });
      ls.set(REV_KEY, Date.now()); await write(); listen();
    },
    // 로그인한 뒤 항목별 잠금 바꾸기. 처음 잠그는 거면 비밀번호부터 정한다
    async setLock(sel) {
      sel = { port: !!sel?.port, grades: !!sel?.grades };
      if (anyLock(sel) && !key) return set({ needPass: 'create', passMode: 'enable', passErr: '', pend: sel });
      if (!anyLock(sel)) dropKey();
      const on = (sel.port && !state.lock.port) || (sel.grades && !state.lock.grades);
      set({ lock: sel });
      ls.set(REV_KEY, Date.now()); await write();
      App().toast(on ? '잠금을 켰어요.' : '잠금을 껐어요.');
    },
    // 새 비밀번호 정하기: 처음 / 잠금 켜기 / 바꾸기 / 잊어서 다시 시작
    async setPass(pass) {
      set({ busy: true, passErr: '' });
      try {
        const mode = state.passMode, sel = state.pend || state.lock;
        salt = crypto.getRandomValues(new Uint8Array(16));
        key = await deriveKey(pass, salt);
        await saveKey();
        if (mode === 'reset' && cloud?.data) {
          // 공유 기록은 계정 것을 쓰고, 잠긴 항목은 이 기기 것으로 다시 잠근다
          const L = App().get(), sec = {};
          try { Object.assign(sec, cloud.portData ? { port: JSON.parse(cloud.portData) } : {}, cloud.gradeData ? JSON.parse(cloud.gradeData) : {}) } catch (e) {}
          if (sel.port) sec.port = L.port || [];
          if (sel.grades) GRADES.forEach(k => sec[k] = L[k] || []);
          useCloud(JSON.parse(cloud.data), sec, cloud.rev);
        }
        set({ needPass: '', passMode: '', busy: false, lock: sel, pend: null });
        ls.set(REV_KEY, Date.now());
        await write(); listen();
        App().toast(mode === 'change' ? '동기화 비밀번호를 바꿨어요.' : `${names(sel)} 잠가서 계정에 저장했어요.`);
      } catch (e) { console.error(e); set({ busy: false, passErr: '비밀번호를 정하지 못했어요. 다시 해 주세요.' }) }
    },
    async unlock(pass) {
      if (!cloud?.kdf) return;
      set({ busy: true, passErr: '' });
      try {
        const s = unb64(cloud.kdf.salt), k = await deriveKey(pass, s);
        await open(k, cloud.port);                      // 비밀번호가 틀리면 여기서 실패한다
        key = k; salt = s; await saveKey();
        set({ needPass: '', busy: false });
        await merge(cloud);
      } catch (e) { set({ busy: false, passErr: '비밀번호가 맞지 않아요.' }) }
    },
    reset() { set({ needPass: 'create', passMode: 'reset', passErr: '', pend: lockOf(cloud || {}) }) },
    changePass() { set({ needPass: 'create', passMode: 'change', passErr: '', pend: null }) },
    cancelPass() {
      if (state.passMode === 'change' || state.passMode === 'enable') set({ needPass: '', passMode: '', passErr: '', pend: null });
      else if (!cloud || !cloud.format || cloud.format < 2) set({ needPass: 'choose', passMode: '', passErr: '', pend: null });
    },
  });
  set({ ready: true });
}

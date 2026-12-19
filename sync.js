// 드림 온: Google 로그인과 계정 동기화 (Firebase Authentication + Cloud Firestore)
//
// 기록마다 저장되는 곳이 다르다.
//   - 일정, 할 일, 타임테이블, 메모장 등: 계정(Firestore)에 그대로 저장
//   - 잠금을 켜면: 포트폴리오(S.port)와 성적(S.school, S.mock)을 동기화 비밀번호로 이 기기 안에서
//     암호화(PBKDF2 + AES-GCM)한 뒤 한 덩어리로 저장한다. Firebase 프로젝트 주인도 내용을 볼 수 없다.
//     비밀번호는 어디에도 저장하거나 보내지 않는다.
//   - 잠금을 끄면(선택): 포트폴리오와 성적도 다른 기록처럼 그대로 저장한다.
//
// firebase-config.js 에 설정이 없으면 아무것도 하지 않는다.
const cfg = window.DREAMON_FIREBASE;
const V = '13.5.1';
const ITER = 600000;            // PBKDF2 반복 횟수
const MAX = 900000;             // Firestore 문서 한도(1MiB)보다 여유 있게
const GRADES = ['school', 'mock'];
const DEV_KEY = 'dreamon.device', REV_KEY = 'dreamon.rev', SYNC_KEY = 'dreamon.synced', UID_KEY = 'dreamon.uid', KEY_PREFIX = 'dreamon.key.';

const ls = {
  get: k => { try { return localStorage.getItem(k) } catch (e) { return null } },
  set: (k, v) => { try { localStorage.setItem(k, String(v)) } catch (e) {} },
  del: k => { try { localStorage.removeItem(k) } catch (e) {} },
};
const num = k => +(ls.get(k) || 0);
const device = ls.get(DEV_KEY) || (() => { const d = Math.random().toString(36).slice(2, 10); ls.set(DEV_KEY, d); return d })();
const App = () => window.DreamOn;

const state = { ready: false, user: null, status: '', at: 0, err: '', busy: false, conflict: null, needPass: '', passMode: '', passErr: '', locked: false };
const set = o => { Object.assign(state, o); App()?.redraw?.() };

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
  window.DreamOnSync = { state, push() {}, login() {}, logout() {}, resolve() {}, setPass() {}, unlock() {}, reset() {}, changePass() {}, cancelPass() {}, passErr() {}, choose() {}, enableLock() {}, disableLock() {} };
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
  // 계정에 올라가는 부분(성적 빼고, 포트폴리오는 따로)
  const shared = S => { const o = { ...S }; delete o.port; GRADES.forEach(k => delete o[k]); return o };
  const J = v => JSON.stringify(v ?? []);
  // sec = { port, school?, mock? } : 잠근 덩어리에는 성적도 들어 있다(예전 형식은 포트폴리오 배열만)
  const sameAs = (S, plain, sec) => JSON.stringify(shared(S)) === JSON.stringify(plain) && J(S.port) === J(sec.port)
    && GRADES.every(k => !(k in sec) || J(S[k]) === J(sec[k]));

  const portOf = async c => {
    if (!c.kdf) return { port: JSON.parse(c.portData || '[]'), ...(c.gradeData ? JSON.parse(c.gradeData) : {}) };
    const o = await open(key, c.port);
    return Array.isArray(o) ? { port: o } : o;
  };
  const saveKey = async () => ls.set(KEY_PREFIX + uid, JSON.stringify({ salt: b64(salt), k: b64(await crypto.subtle.exportKey('raw', key)) }));
  async function loadKey(saltB64) {
    try {
      const o = JSON.parse(ls.get(KEY_PREFIX + uid) || 'null');
      if (!o || o.salt !== saltB64) return false;
      key = await crypto.subtle.importKey('raw', unb64(o.k), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
      salt = unb64(o.salt); return true;
    } catch (e) { return false }
  }

  async function write() {
    if (!ref || state.conflict || state.needPass) return;
    if (writing) { again = true; return }
    writing = true;
    try {
      const S = App().get();
      const plain = JSON.stringify(shared(S));
      const port = key ? await seal(key, { port: S.port || [], school: S.school || [], mock: S.mock || [] }) : null, portData = key ? null : JSON.stringify(S.port || []),
        gradeData = key ? null : JSON.stringify({ school: S.school || [], mock: S.mock || [] });
      if (plain.length + (port ? port.ct.length : portData.length + gradeData.length) > MAX) { writing = false; return set({ status: 'error', err: '기록이 너무 많아 계정에 저장할 수 없어요. 설정 → 백업으로 파일을 받아 두세요.' }) }
      const rev = num(REV_KEY) || Date.now();
      set({ status: navigator.onLine ? 'saving' : 'offline' });
      await F.setDoc(ref, key
        ? { app: 'dream-on', format: 2, lock: true, data: plain, port, kdf: { salt: b64(salt), iter: ITER }, rev, device, updatedAt: F.serverTimestamp() }
        : { app: 'dream-on', format: 2, lock: false, data: plain, portData, gradeData, rev, device, updatedAt: F.serverTimestamp() });
      ls.set(SYNC_KEY, rev);
      set({ status: 'synced', at: Date.now(), err: '' });
    } catch (e) { console.error(e); set({ status: 'error', err: msg(e) }) }
    writing = false;
    if (again) { again = false; write() }
  }
  const push = () => { if (!ref || state.conflict || state.needPass) return; clearTimeout(timer); set({ status: navigator.onLine ? 'saving' : 'offline' }); timer = setTimeout(write, 1200) };

  // 계정 기록으로 바꾸되, 성적은 이 기기 것을 그대로 둔다
  // 계정 기록으로 바꾼다. 계정에 성적이 없으면(예전 형식) 이 기기 성적을 그대로 둔다
  function useCloud(plain, sec, rev, dropSampleGrades = false) {
    const L = App().get();
    const next = { ...plain, port: sec.port };
    GRADES.forEach(k => next[k] = k in sec ? sec[k] : dropSampleGrades ? [] : (L[k] || []));
    App().put(next);
    ls.set(REV_KEY, rev); ls.set(SYNC_KEY, rev);
    set({ conflict: null, status: 'synced', at: Date.now(), err: '' });
  }

  async function merge(c) {
    const plain = JSON.parse(c.data), sec = await portOf(c);
    const L = App().get();
    const localEdited = num(REV_KEY) > num(SYNC_KEY);
    // 이 기기에만 있던 성적과 계정의 성적이 다르면, 조용히 덮어쓰지 않고 묻는다
    const gradeClash = !L.sample && GRADES.some(k => k in sec && (L[k] || []).length && J(L[k]) !== J(sec[k]));
    if (sameAs(L, plain, sec)) { ls.set(SYNC_KEY, c.rev); set({ status: 'synced', at: Date.now() }) }
    else if (!gradeClash && (L.sample || !localEdited || (ls.get(UID_KEY + '.prev') === uid && c.rev > num(REV_KEY)))) useCloud(plain, sec, c.rev, !!L.sample); // 처음 받을 때 이 기기가 예시 기록이면 예시 성적은 지운다
    else set({ conflict: { when: when(c.rev), plain, sec, rev: c.rev }, status: '' });
    listen();
  }

  function listen() {
    unsub?.();
    unsub = F.onSnapshot(ref, async snap => {
      if (!snap.exists() || snap.metadata.hasPendingWrites || state.conflict || state.needPass) return;
      const c = snap.data();
      if (c.kdf && (!key || c.kdf.salt !== b64(salt))) {
        const was = state.locked;
        if (await loadKey(c.kdf.salt)) set({ locked: true });
        else { key = null; cloud = c; return set({ needPass: 'unlock', passMode: '', locked: true, passErr: was ? '다른 기기에서 동기화 비밀번호를 바꿨어요. 새 비밀번호를 입력해 주세요.' : '다른 기기에서 포트폴리오와 성적 잠금을 켰어요. 동기화 비밀번호를 입력해 주세요.' }) }
      }
      if (!c.kdf && key) { key = null; salt = null; ls.del(KEY_PREFIX + uid); set({ locked: false }); App().toast('다른 기기에서 잠금을 껐어요.') }
      // 다른 기기에서 더 새로 저장했고, 이 기기에 아직 안 올린 변경이 없을 때만 받아 온다
      if (c.device !== device && c.rev > num(SYNC_KEY) && num(REV_KEY) <= num(SYNC_KEY)) {
        try { useCloud(JSON.parse(c.data), await portOf(c), c.rev) } catch (e) { console.error(e) }
      }
    }, e => { console.error(e); set({ status: 'error', err: msg(e) }) });
  }

  async function connect(user) {
    uid = user.uid; ref = F.doc(db, 'users', uid); key = null; salt = null;
    set({ user: { name: user.displayName, email: user.email }, status: 'loading', err: '', busy: false, needPass: '', passMode: '', passErr: '', conflict: null });
    ls.set(UID_KEY + '.prev', ls.get(UID_KEY) || '');
    if (ls.get(UID_KEY) !== uid) ls.set(SYNC_KEY, 0);
    ls.set(UID_KEY, uid);
    let snap;
    try { snap = await F.getDoc(ref) } catch (e) { console.error(e); return set({ status: 'error', err: msg(e) }) }
    cloud = snap.exists() ? snap.data() : null;
    if (!cloud || cloud.format !== 2) return set({ needPass: 'choose', passMode: '', status: '' });   // 처음: 잠글지 고르기
    if (!cloud.kdf) { set({ locked: false }); return merge(cloud) }                                  // 잠금 없이 쓰는 계정
    set({ locked: true });
    if (await loadKey(cloud.kdf.salt)) {
      try { return await merge(cloud) } catch (e) { key = null; ls.del(KEY_PREFIX + uid) }      // 저장된 열쇠가 안 맞으면 다시 묻는다
    }
    set({ needPass: 'unlock', passMode: '', status: '' });
  }

  A.onAuthStateChanged(auth, user => {
    if (user) connect(user);
    else { unsub?.(); unsub = null; ref = null; key = null; cloud = null; set({ user: null, status: '', conflict: null, busy: false, needPass: '', passMode: '', passErr: '' }) }
  });
  A.getRedirectResult(auth).catch(e => set({ err: msg(e) }));
  addEventListener('online', () => { if (ref && state.status === 'offline') write() });
  addEventListener('offline', () => { if (ref && state.status === 'saving') set({ status: 'offline' }) });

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
    // 새 비밀번호 정하기: 처음 / 바꾸기 / 잊어서 다시 시작
    async setPass(pass) {
      set({ busy: true, passErr: '' });
      try {
        const mode = state.passMode;
        salt = crypto.getRandomValues(new Uint8Array(16));
        key = await deriveKey(pass, salt);
        await saveKey();
        if (mode === 'reset' && cloud?.data) {
          // 일정 같은 공유 기록은 계정 것을 쓰고, 포트폴리오와 성적은 이 기기 것으로 다시 잠근다
          const L = App().get(); useCloud(JSON.parse(cloud.data), { port: L.port || [], school: L.school || [], mock: L.mock || [] }, cloud.rev);
        }
        set({ needPass: '', passMode: '', busy: false, locked: true });
        ls.set(REV_KEY, Date.now());
        await write(); listen();
        App().toast(mode === 'change' ? '동기화 비밀번호를 바꿨어요.' : '포트폴리오와 성적을 잠가서 계정에 저장했어요.');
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
    reset() { set({ needPass: 'create', passMode: 'reset', passErr: '' }) },
    changePass() { set({ needPass: 'create', passMode: 'change', passErr: '' }) },
    enableLock() { set({ needPass: 'create', passMode: 'enable', passErr: '' }) },
    cancelPass() {
      if (state.passMode === 'change' || state.passMode === 'enable') set({ needPass: '', passMode: '', passErr: '' });
      else if (!cloud || cloud.format !== 2) set({ needPass: 'choose', passMode: '', passErr: '' });
    },
    // 처음 로그인: 'lock' 이면 비밀번호 만들기, 'open' 이면 잠금 없이 시작
    async choose(how) {
      if (how === 'lock') return set({ needPass: 'create', passMode: '', passErr: '' });
      key = null; salt = null;
      set({ needPass: '', passMode: '', locked: false });
      ls.set(REV_KEY, Date.now()); await write(); listen();
    },
    async disableLock() {
      key = null; salt = null; ls.del(KEY_PREFIX + uid);
      set({ locked: false }); ls.set(REV_KEY, Date.now()); await write();
      App().toast('잠금을 껐어요.');
    },
  });
  set({ ready: true });
}

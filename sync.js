// 드림 온: Google 로그인과 계정 동기화 (Firebase Authentication + Cloud Firestore)
// firebase-config.js 에 설정이 없으면 아무것도 하지 않는다. 앱은 이 기기 저장만으로 그대로 동작한다.
const cfg = window.DREAMON_FIREBASE;
const V = '13.5.1';
const DEV_KEY = 'dreamon.device', REV_KEY = 'dreamon.rev', SYNC_KEY = 'dreamon.synced', UID_KEY = 'dreamon.uid';
const MAX = 900000; // Firestore 문서 한도(1MiB)보다 여유 있게

const ls = {
  get: k => { try { return localStorage.getItem(k) } catch (e) { return null } },
  set: (k, v) => { try { localStorage.setItem(k, String(v)) } catch (e) {} },
  del: k => { try { localStorage.removeItem(k) } catch (e) {} },
};
const num = k => +(ls.get(k) || 0);
const device = ls.get(DEV_KEY) || (() => { const d = Math.random().toString(36).slice(2, 10); ls.set(DEV_KEY, d); return d })();
const App = () => window.DreamOn;

const state = { ready: false, user: null, status: '', at: 0, err: '', busy: false, conflict: null };
const ui = () => App()?.redraw?.();
const set = o => { Object.assign(state, o); ui() };

const ERR = {
  'auth/unauthorized-domain': '이 주소는 아직 로그인이 허용되지 않았어요. Firebase 설정의 "승인된 도메인"에 이 주소를 추가해 주세요.',
  'auth/network-request-failed': '인터넷 연결을 확인해 주세요.',
  'auth/too-many-requests': '시도가 너무 많아요. 잠시 뒤에 다시 해 주세요.',
  'auth/operation-not-allowed': 'Firebase 설정에서 Google 로그인이 켜져 있지 않아요.',
  'permission-denied': '계정 저장소에 접근할 권한이 없어요. Firestore 보안 규칙을 확인해 주세요.',
};
const msg = e => ERR[e?.code] || '문제가 생겼어요. 잠시 뒤에 다시 해 주세요.';

if (cfg && cfg.apiKey) {
  window.DreamOnSync = { state, push: () => {}, login: () => {}, logout: () => {}, resolve: () => {} };
  ui();
  try { await start() } catch (e) { console.error(e); set({ ready: true, err: '로그인 기능을 불러오지 못했어요. 인터넷 연결을 확인해 주세요.' }) }
}

async function start() {
  const base = `https://www.gstatic.com/firebasejs/${V}/`;
  const [{ initializeApp }, A, F] = await Promise.all([
    import(base + 'firebase-app.js'), import(base + 'firebase-auth.js'), import(base + 'firebase-firestore.js')]);
  const app = initializeApp(cfg);
  const auth = A.getAuth(app);
  const db = F.getFirestore(app);
  let ref = null, unsub = null, timer = 0, writing = false, again = false;

  const json = () => JSON.stringify(App().get());
  const when = ms => ms ? new Date(ms).toLocaleString('ko-KR', { month: 'long', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : '';

  async function write() {
    if (!ref || state.conflict) return;
    if (writing) { again = true; return }
    const data = json();
    if (data.length > MAX) return set({ status: 'error', err: '기록이 너무 많아 계정에 저장할 수 없어요. 설정 → 백업으로 파일을 받아 두세요.' });
    writing = true;
    const rev = num(REV_KEY) || Date.now();
    set({ status: navigator.onLine ? 'saving' : 'offline' });
    try {
      await F.setDoc(ref, { data, rev, device, app: 'dream-on', format: 1, updatedAt: F.serverTimestamp() });
      ls.set(SYNC_KEY, rev);
      set({ status: 'synced', at: Date.now(), err: '' });
    } catch (e) { console.error(e); set({ status: 'error', err: msg(e) }) }
    writing = false;
    if (again) { again = false; write() }
  }
  const push = () => { if (!ref || state.conflict) return; clearTimeout(timer); set({ status: navigator.onLine ? 'saving' : 'offline' }); timer = setTimeout(write, 1200) };

  function useCloud(c) {
    App().put(JSON.parse(c.data));
    ls.set(REV_KEY, c.rev); ls.set(SYNC_KEY, c.rev);
    set({ conflict: null, status: 'synced', at: Date.now(), err: '' });
  }

  function listen() {
    unsub?.();
    unsub = F.onSnapshot(ref, snap => {
      if (!snap.exists() || snap.metadata.hasPendingWrites || state.conflict) return;
      const c = snap.data();
      // 다른 기기에서 더 새로 저장했고, 이 기기에 아직 안 올린 변경이 없을 때만 받아 온다
      if (c.device !== device && c.rev > num(SYNC_KEY) && num(REV_KEY) <= num(SYNC_KEY)) useCloud(c);
    }, e => { console.error(e); set({ status: 'error', err: msg(e) }) });
  }

  async function connect(user) {
    ref = F.doc(db, 'users', user.uid);
    set({ user: { name: user.displayName, email: user.email }, status: 'loading', err: '', busy: false });
    const sameUser = ls.get(UID_KEY) === user.uid;
    if (!sameUser) ls.set(SYNC_KEY, 0);
    ls.set(UID_KEY, user.uid);
    let snap;
    try { snap = await F.getDoc(ref) } catch (e) { console.error(e); return set({ status: 'error', err: msg(e) }) }
    const local = App().get();
    if (!snap.exists()) { await write(); listen(); return }          // 계정이 비어 있으면 이 기기 기록을 올린다
    const c = snap.data();
    const localEdited = num(REV_KEY) > num(SYNC_KEY);
    if (c.data === json()) { ls.set(SYNC_KEY, c.rev); set({ status: 'synced', at: Date.now() }) }
    else if (local.sample || !localEdited || (sameUser && c.rev > num(REV_KEY))) useCloud(c); // 예시 기록이거나 이 기기에서 바꾼 게 없으면 계정 기록을 쓴다
    else set({ conflict: { when: when(c.rev), cloud: c }, status: '' });   // 둘 다 바뀌었으면 사용자에게 묻는다
    listen();
  }

  A.onAuthStateChanged(auth, user => {
    if (user) connect(user);
    else { unsub?.(); unsub = null; ref = null; set({ user: null, status: '', conflict: null, busy: false }) }
  });
  A.getRedirectResult(auth).catch(e => set({ err: msg(e) }));
  addEventListener('online', () => { if (ref && state.status === 'offline') write() });
  addEventListener('offline', () => { if (ref && state.status === 'saving') set({ status: 'offline' }) });

  Object.assign(window.DreamOnSync, {
    push,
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
    async logout() { clearTimeout(timer); if (state.status === 'saving') await write(); await A.signOut(auth); App().toast('로그아웃했어요. 이 기기의 기록은 남아 있어요.') },
    async resolve(which) {
      const c = state.conflict?.cloud; if (!c) return;
      if (which === 'cloud') useCloud(c);
      else { set({ conflict: null }); ls.set(REV_KEY, Date.now()); await write() }
    },
  });
  set({ ready: true });
}

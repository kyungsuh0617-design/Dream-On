// Firebase 웹 앱 설정을 여기에 붙여 넣으면 Google 로그인과 계정 동기화가 켜집니다.
// (Firebase 콘솔 → 프로젝트 설정 → 내 앱 → SDK 설정 및 구성 → "구성")
// 이 값들은 비밀번호가 아니라 앱을 가리키는 주소 같은 것이라 공개 저장소에 올려도 됩니다.
// 실제로 기록을 지키는 것은 firestore.rules 의 보안 규칙입니다.
window.DREAMON_FIREBASE = null;
/* 예시
window.DREAMON_FIREBASE = {
  apiKey: "...",
  authDomain: "....firebaseapp.com",
  projectId: "...",
  storageBucket: "....firebasestorage.app",
  messagingSenderId: "...",
  appId: "..."
};
*/

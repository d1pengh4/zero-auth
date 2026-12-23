# ZERO

**Prove who you are without revealing who you are.**
개인정보를 받지 않고 "이 사람은 OO 소속이다"만 증명하는 오픈소스 인증 SDK.
대학생, 직장인, 공무원, 의료인처럼 **기관 메일이 있는 모든 신원**에 쓸 수 있습니다.

```ts
// 사용자 기기 (브라우저): 메일은 기기 밖으로 나가지 않음
await preload();                // 페이지를 열 때 프로버 예열
const proof = await prove(eml, {
  scope: "campus-market.kr",    // 이 서비스 전용 증명
  challenge: sessionNonce,      // 이 가입 세션 전용 (가로챈 증명 재사용 불가)
  set: universities,            // 한국 대학 집합 (company / public / hospital ...)
  revealDomain: false,          // 어느 대학인지도 숨기기
  minTimestamp: now - 30 * DAY, // 최근 30일 내 활성 계정임을 증명
});

// 서비스 서버: 네트워크 호출 없음
const r = await verify(proof, { scope: "campus-market.kr", challenge: sessionNonce, accept: [universities], maxAgeDays: 30 });
// → { valid: true, category: "university", mode: "unique", nullifier: "0x…", domain: undefined }
```

## ZERO Pass: 한 번 등록, 어디서나 1초

```ts
// 최초 1회 (약 20초): 기관 메일로 등록. 기기에는 비밀값만 남고 메일은 버립니다
const { proof, commitment, pass } = await enroll(eml, { set: universities });
await fetch(ENROLL_URL + "/enroll", { method: "POST", body: JSON.stringify({ proof, commitment }) });
savePassOnDevice(pass);

// 이후 모든 서비스 (약 1초)
const leaves = (await (await fetch(ENROLL_URL + "/members/university")).json()).leaves;
const p = await provePass(pass, { scope: "campus-market.kr", challenge, leaves });
// 서비스 서버
const r = await verifyPass(p, { scope: "campus-market.kr", challenge, roots });
```

서비스별 nullifier가 기기 비밀값에서 나오기 때문에, **중복 가입 방지와 "주소 목록으로도 역추적 불가"를 동시에** 만족합니다. 자세한 트레이드오프는 [SECURITY.md](SECURITY.md#4-1-zero-pass-한-번-등록-빠른-재사용)에 있습니다.

## ZERO Connect: "ZERO로 인증하기" 버튼

```ts
const proof = await zeroConnect({ challenge, accept: ["university"] }); // 지갑 팝업 → 동의 → 약 1초 증명
// 서버: verifyPass(proof, { scope: "https://campus-market.kr", challenge, roots })
```

지갑 팝업은 증명의 scope를 **요청한 페이지의 출처(origin)로 강제**합니다. 브라우저의 postMessage `event.origin`에서 가져오며 요청 값은 쓰지 않습니다. 그래서 피싱 사이트가 받아 간 증명은 진짜 서비스에서 통하지 않습니다. 데모: `demo/service.html`(서비스), `demo/connect.html`(지갑).

## 왜 ZERO인가

| | 기존 인증 (메일 코드 / 증명서 업로드) | ZERO |
|---|---|---|
| 서비스가 저장하는 개인정보 | 이메일, 이름, 학번·사번, 증명서 사진 | **없음** (nullifier 해시 하나) |
| 유출 시 피해 | 개인정보보호법 신고·과징금 | 유출될 개인정보 자체가 없음 |
| 공개 범위 | 전부 | **선택**: 기관명 공개 또는 "집합 소속"만 |
| 중복 가입 방지 | 이메일 대조 | 서비스별 nullifier (같은 사람 = 같은 값) |
| 서비스 간 추적 | 같은 이메일로 연결 가능 | 서비스마다 다른 nullifier → 연결 불가 |
| 기관 협조 | 필요 (API·제휴) | **불필요**: 기관 메일 서버가 이미 하는 DKIM 서명을 재활용 |
| 퇴사자·졸업생 | 별도 확인 필요 | **신선도 증명**: 최근 N일 내 발송 메일만 인정 |

### 경쟁력 포인트

1. **기관 협조 없이 바로 동작**: 모든 기관 메일에는 이미 DKIM 전자서명이 붙어 있습니다.
2. **한국 기관 DKIM 레지스트리**: 카테고리별 Merkle 집합으로 관리합니다(`registry/`).
3. **실측에 맞춘 설계**: 한국 대학 대부분이 1024비트 키를 써서 1024/2048비트 회로를 모두 제공합니다.
4. **ESP 키 자동 차단**: SendGrid·Mailchimp 같은 마케팅 발송 서비스의 키를 인정하면, 캠페인 권한이 있는 사람이 임의의 주소로 신원을 무한정 만들 수 있습니다. 레지스트리 빌더가 이런 키를 CNAME으로 탐지해 제외합니다(실측 18개 제외).
5. **선택적 공개 + 신선도 증명**: 일반 zk-email 예제에는 없는 제품 수준의 기능입니다.

## 레지스트리 현황 (2026-12-23, DNS 자동 수집)

| 집합 | 지원 기관 | 예시 |
|---|---|---|
| `university` | 30 / 40 | 서울대, 연세대, 고려대, 성균관대, POSTECH, 한양대 외 |
| `company` | 14 / 25 | **삼성전자**, SK, 네이버(네이버웍스), 토스, 우아한형제들, KT, 쿠팡, 당근, 엔씨소프트 외 |
| `hospital` | 4 / 5 | 서울대병원, 서울아산병원, 고려대의료원, 가톨릭중앙의료원 |
| `public` | 1 / 7 | 한국장학재단 |

- 키는 시스템 DNS, Google DoH, Cloudflare DoH 세 곳의 응답이 일치할 때만 등록합니다.
- 마케팅 발송 키(ESP CNAME, Mailchimp `k2`/`k3`, `ems` 등)는 제외합니다.
- `scripts/discover-selectors.ts`로 국내 그룹웨어(네이버웍스, 하이웍스, 다우오피스 등)와 날짜형 셀렉터까지 약 150개 이름을 탐색합니다.
- **실제 메일로 처음부터 끝까지 검증한 기관: 삼성전자, 성균관대(네이버웍스), 서울시립대(스팸스나이퍼, simple 정규화)**. 공개 메일링 리스트 아카이브의 실제 메일 → 실제 레지스트리 → 증명·검증 통과. 나머지 기관은 DNS에서 키를 찾았다는 뜻이며, 실제 메일함 서명에 쓰이는지는 실제 메일로 확인해야 합니다.

## 동작 방식

```
사용자: 기관 계정으로 아무 메일 발송 → .eml 다운로드 → 브라우저에 드롭
  │
  ▼  (브라우저 안에서) DKIM 확인 → Noir 회로 실행 → UltraHonk 증명
  │   공개: 집합 루트, (선택) 도메인, nullifier, scope, (선택) 최소 발송 시각
  │   비공개: 이메일 주소, 이름, 메일 내용, 어떤 키로 서명됐는지
  ▼
서비스: ① scope ② 허용 집합 루트 ③ 신선도·공개 정책 ④ SNARK 검증
```

회로(`circuits/`)가 증명하는 것:
- 헤더의 RSA DKIM 서명이 유효함 (키 크기별 회로: 1024 / 2048)
- `From:` 주소가 `<local>@<domain>`이고 `@`가 정확히 하나임
- `leaf = Poseidon2(Poseidon2(RSA modulus), 도메인, 키 크기)`가 집합 Merkle 트리(깊이 10)에 포함됨. 키와 도메인이 묶여 있어서 A 기관 키로 B 기관을 사칭할 수 없음
- (선택) 서명된 DKIM `t=` 타임스탬프가 `min_timestamp` 이상
- `nullifier = Pedersen(소문자 주소, scope)`. 기관명 공개 여부와 무관하게 같음

| 회로 | 게이트 수 | 증명 크기 단위 | 검증 |
|---|---|---|---|
| 2048비트 | 129,353 | 2^17 | 약 20~100ms |
| 1024비트 | 116,366 | 2^17 | 약 20~100ms |
| 2048비트 대형 (서명 헤더 1,536바이트까지) | 197,564 | 2^18 | 약 20~100ms |
| 1024비트 대형 | 184,577 | 2^18 | 약 20~100ms |
| **ZERO Pass** | **6,730** | 2^13 | 증명 약 1.2초 |

SDK가 서명 헤더 크기를 보고 표준 회로를 우선 쓰고, 넘칠 때만 대형 회로로 전환합니다("나에게 보내기" 메일은 보통 약 400바이트).

**속도 최적화 (v2.1):** UltraHonk는 회로를 2의 거듭제곱 크기로 올림해서 증명하므로, 19.3만 게이트(2^18)를 12.9만(2^17)으로 줄이면 증명 연산량이 절반이 됩니다.
- 리프와 Merkle 트리를 circom식 Poseidon에서 bb 네이티브 **Poseidon2**로 교체하고, 키는 modulus만 커밋합니다(redc는 비제약 힌트라 불필요).
- From 파서를 직접 구현해 주소 루프를 320자에서 128자로 줄였습니다. upstream이 검사하지 않던 From 값 처음 5바이트의 줄바꿈도 검사합니다.
- 서명 헤더 상한을 1024에서 768바이트로 줄였습니다(보통 500~750바이트이며, 넘으면 제목을 짧게 해서 다시 보내도록 안내).

같은 기기·같은 부하에서 번갈아 측정(A/B, 2048비트):

| | 최적화 전 | 최적화 후 | 개선 |
|---|---|---|---|
| 네이티브 bb | 16.8 / 24.8 / 22.2초 | 12.0 / 10.6 / 10.8초 | 약 2배 |
| WASM (bb.js, 브라우저 엔진) | 42.1 / 38.1 / 34.7초 | 30.8 / 23.1 / 21.8초 | 약 1.6배 |

측정 당시 기기 부하가 높아(부하 평균 22~35, 8코어) 절대 수치는 실제보다 느립니다. 유휴 상태 기기에서는 더 빠릅니다. `preload()`로 페이지를 열 때 프로버를 미리 데워 두면 첫 증명의 초기화 비용을 숨길 수 있습니다.

## 활용 예

| 서비스 | 집합 | 정책 |
|---|---|---|
| 대학생 중고거래·커뮤니티 | `university` | 기관명 공개, 최근 180일 |
| 직장인 익명 커뮤니티 | `company` | 기관명 숨김 또는 공개 |
| 공무원 전용 서비스 | `public` | 최근 30일 |
| 의료인 커뮤니티 | `hospital` | 기관명 숨김 |
| 내부 고발·익명 설문 | 아무 집합 | 기관명 숨김 + 최근 7일 |
| 학생 할인 | `university` | 최근 30일 (졸업생 거르기) |

## 보안

자세한 내용은 [SECURITY.md](SECURITY.md)에 있습니다(위협 모델, 발견하고 고친 취약점 8건, 남은 위험).

- **세션 바인딩**: `challenge`로 증명을 가입 세션 하나에 묶습니다.
- **nullifier 모드**: `unique`(한 사람당 하나, 주소 목록 보유자는 역추적 가능)와 `anonymous`(기기 비밀값 기반 가명, 기관도 역추적 불가, 가명 여러 개 생성 가능) 중 서비스가 고릅니다(`allowAnonymous`). 두 성질을 동시에 갖는 것은 신뢰할 제3자 없이는 원리적으로 불가능합니다.
- **레지스트리 무결성**: 리졸버 3곳 합의, ESP 키 차단, 키 이력과 교체 유예 기간, 폐기 키 제외.
- **검증 현황**: Noir 단위 테스트, 공격 테스트, end-to-end 테스트, 실제 운영 메일(iCloud, Outlook/M365) 통과. 실제 한국 기관 메일 검증과 외부 감사는 아직입니다.

## 구조

```
circuits/
  core/        주소 파싱, 도메인, Merkle 멤버십, t= 파싱, nullifier
  email_2048/  2048비트 DKIM 회로
  email_1024/  1024비트 DKIM 회로
sdk/           @zero-id/sdk: inspectEmail / prove / verify / buildSet (Node, 브라우저)
  examples/    verifier-server.ts: challenge 발급, 가입, 중복 차단 (의존성 없음)
               enrollment-server.ts: ZERO Pass 등록 로그 (회원 트리 공개, 재검증 가능)
demo/          index.html 시나리오 데모, app.html 실제 메일 인증 앱, 영상 녹화 스크립트
registry/      orgs.json (기관·키), sets.json (카테고리별 Merkle 루트)
fixtures/      테스트용 DKIM 서명 메일 (가상 기관)
```

## 개발

필요 도구: Node 20 이상, `nargo 1.0.0-beta.5`, `bb 0.84.0`, (영상 제작 시) ffmpeg

```bash
cd sdk && npm install
npm run circuit    # 회로 컴파일 + 검증키 생성
npm run fixture    # 테스트용 서명 메일 생성
npm test           # 공격 테스트 + end-to-end 테스트 (실제 ZK 증명, 약 6분)
npx tsx scripts/real-mail.ts a.eml  # 실제 메일로 파이프라인 검증
npm run registry   # DNS에서 기관 DKIM 키 갱신 + 집합 루트 재계산

ZERO_REGISTRY=../registry/orgs.json npx tsx examples/verifier-server.ts   # 검증 서버 :8787

cd ../demo && npm install
npm run dev        # http://localhost:5173 (시나리오 데모), /app.html (내 메일로 인증)
node scripts/record.mjs video && node scripts/make-video.mjs video   # 데모 영상
```

## 로드맵

- [x] 1024/2048비트 DKIM 회로, SDK, end-to-end 테스트
- [x] 기관 집합 일반화 (대학·기업·공공·병원), 선택적 공개, 신선도 증명
- [x] 브라우저 증명, 데모, 데모 영상
- [x] ESP 키 차단
- [x] 자체 보안 리뷰 (취약점 8건 수정), 세션 바인딩, 익명 모드, 레지스트리 강화
- [x] 실제 운영 메일(iCloud, Outlook/M365)로 회로 검증
- [x] 실제 메일 인증 웹 앱, inspectEmail, 검증 서버 예제, npm 패키지 구성 (설치 테스트 통과)
- [x] 셀렉터 탐색 확장 (국내 그룹웨어), 대량 발송 셀렉터 차단
- [x] **실제 한국 기관 메일로 end-to-end 검증**: 삼성전자, 성균관대, 서울시립대. 대형 헤더 회로, simple 헤더 정규화 지원
- [x] **ZERO Pass**: 한 번 등록 후 약 1초 재사용, 등록 로그와 서버 예제
- [x] **ZERO Connect**: "ZERO로 인증하기" 버튼, 지갑 팝업, 출처 기반 scope (피싱 재사용 차단)
- [ ] 더 많은 기관의 실제 메일 검증, 공공기관 셀렉터 수집
- [ ] 외부 보안 감사
- [ ] `.eml` 없는 흐름 (Gmail/Outlook API, 브라우저 안에서만, OAuth 클라이언트 필요)
- [ ] npm 배포
- [x] 회로 2^18 → 2^17 (증명 약 1.6~2배 빠름)
- [~] Noir 1.1 / bb 5.3 이식: 회로는 완료(`noir-1.1-migration` 브랜치, 10.8만 게이트, zkemail 의존 제거). 브라우저(WASM) 증명 시간이 그대로라 보류
- [ ] 네이티브 앱 프로버 (WASM 대비 약 2배)
- [ ] OPRF 기반 nullifier (중복 방지와 역추적 불가를 함께, 신뢰 서버 필요)
- [ ] 온체인 검증기, 성인 인증(전자여권 NFC), 정부24 전자증명서

## License

MIT

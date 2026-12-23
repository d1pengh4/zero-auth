# ZERO

**Prove who you are without revealing who you are.**
개인정보를 받지 않고 "이 사람은 한국 대학생이다"만 증명하는 오픈소스 인증 SDK.

```ts
// 사용자 기기 (이메일은 기기 밖으로 나가지 않음)
const proof = await proveStudent(eml, { scope: "campus-market.kr" });

// 서비스 서버
const r = await verifyStudent(proof, { scope: "campus-market.kr", registry });
// → { valid: true, university: "연세대학교", domain: "yonsei.ac.kr", nullifier: "0x…" }
```

## 왜 ZERO인가 (경쟁력 포인트)

| | 기존 학생 인증 (메일 코드 / 학생증 업로드) | ZERO |
|---|---|---|
| 서비스가 저장하는 개인정보 | 이메일, 이름, 학번, 학생증 사진 | **없음** (nullifier 해시 하나) |
| 유출 시 피해 | 개인정보보호법 신고·과징금 | 유출될 개인정보 자체가 없음 |
| 중복 가입 방지 | 이메일 대조 | 서비스별 nullifier (같은 학생 = 같은 값) |
| 서비스 간 추적 | 같은 이메일로 연결 가능 | 서비스마다 다른 nullifier → 연결 불가 |
| 대학 협조 | 필요 (API·제휴) | **불필요**: 대학 메일 서버가 이미 하는 DKIM 서명을 재활용 |
| 서버 검증 비용 | 메일 발송 비용 | 검증 약 20ms, 외부 호출 없음 |

1. **발급기관 협조 없이 바로 동작**: 대학이 보내는 모든 메일에는 이미 DKIM 전자서명이 붙어 있습니다. ZERO는 그 서명을 영지식으로 검증합니다.
2. **한국 대학 DKIM 레지스트리**: 글로벌 ZK 프로젝트가 다루지 않는 한국 대학 키를 수집·관리합니다. 현재 주요 40개 대학 중 25곳의 키를 DNS에서 확보했습니다(`registry/universities.json`). 이 데이터가 쌓일수록 해자가 됩니다.
3. **1024비트 키 지원**: 실측 결과 한국 대학 대부분이 아직 1024비트 DKIM 키를 씁니다. 2048비트만 지원하는 일반 zk-email 회로로는 대부분의 학교를 커버할 수 없습니다.
4. **B2B 메시지**: "학생 인증은 하되 개인정보는 0바이트 저장". 컴플라이언스와 유출 리스크 비용을 줄여 줍니다.

## 동작 방식

```
학생: 학교 계정으로 아무 메일 발송 → .eml 다운로드
  │
  ▼  (기기 안에서) DKIM 검증 → Noir 회로 실행 → UltraHonk 증명
  │   공개되는 값: 도메인, DKIM 키 해시, nullifier, scope
  │   숨겨지는 값: 이메일 주소, 이름, 메일 내용
  ▼
서비스: ① scope 일치 ② 키 해시가 해당 대학의 레지스트리 키인지 ③ SNARK 검증
```

회로(`circuits/`)가 증명하는 것:
- 헤더의 RSA DKIM 서명이 유효함 (1024/2048비트, 키 크기별 회로)
- `From:` 헤더의 주소가 `<local>@<domain>`이며 `@`가 정확히 하나임
- 도메인 = 주소의 소문자화된 `@` 뒷부분
- `nullifier = pedersen(소문자화된 주소, scope)`

| 회로 | 게이트 수 | 증명 시간 (M1 8GB, Node) | 검증 |
|---|---|---|---|
| 2048비트 | 161,638 | 약 18초 | 약 20ms |
| 1024비트 | 148,125 | 약 15초 | 약 20ms |

## 보안 모델과 한계 (솔직하게)

- **신뢰 기준점은 레지스트리**: 검증자는 "이 키 해시가 이 도메인의 DKIM 키인가"를 레지스트리로 확인합니다. 레지스트리가 오염되면 위조가 가능하므로, 레지스트리는 DNS 관측 날짜와 함께 공개·감사 가능하게 관리합니다.
- **1024비트 RSA**: 공개적으로 인수분해된 사례는 없지만 국가 수준의 공격자에게는 약한 키입니다. 보안 수준이 높아야 하는 서비스는 `minKeyBits: 2048`을 쓰세요.
- **nullifier 역추적**: 학생 이메일 목록을 가진 검증자는 후보 주소마다 nullifier를 계산해서 대조할 수 있습니다. v2에서는 사용자 비밀값을 섞은 nullifier로 막을 계획입니다.
- **증명은 "메일함 접근 권한"을 증명합니다**: 재학 여부가 아니라 메일 계정 보유를 증명하므로, 졸업생 계정이 유지되는 학교에서는 졸업생도 통과합니다.
- **도메인 공개**: 현재는 어느 대학인지가 공개됩니다. v2에서 Merkle 멤버십을 이용한 "한국 대학생임"만 공개하는 모드를 추가할 예정입니다.
- **업스트림 경고**: 컴파일 중 `noir-bignum v0.6.0`의 Brillig 경고가 나옵니다. zkemail.nr v2.0.0에서 공통으로 나는 경고로, ZERO 코드와는 무관합니다.
- **레지스트리 키 ≠ 학생 메일 키**: DNS에서 찾은 셀렉터가 실제 학생 메일함에 쓰이는지는 실제 메일로 확인해야 합니다.

## 구조

```
circuits/
  core/          주소 파싱, 도메인 추출, nullifier (키 크기와 무관)
  student_2048/  2048비트 DKIM 회로
  student_1024/  1024비트 DKIM 회로
sdk/             @zero-id/sdk (TypeScript)
  src/           proveStudent / verifyStudent / registry
  scripts/       make-fixture, build-registry, build-vk
  test/          end-to-end 테스트 (실제 증명 생성·검증)
registry/        한국 대학 DKIM 키 레지스트리
fixtures/        테스트용 DKIM 서명 메일 (가상 test.ac.kr)
```

## 개발

필요 도구: Node 20 이상, `nargo 1.0.0-beta.5` (`noirup -v 1.0.0-beta.5`), `bb 0.84.0` (`bbup -v 0.84.0`)

```bash
cd sdk && npm install
npm run circuit    # 회로 컴파일 + 검증키 생성
npm run fixture    # 테스트용 서명 메일 생성
npm test           # end-to-end 테스트 (약 2~3분, 실제 ZK 증명 포함)
npm run registry   # DNS에서 대학 DKIM 키 갱신
```

## 로드맵

- [x] 1024/2048비트 DKIM 학생 증명 회로, SDK, end-to-end 테스트
- [x] 한국 대학 DKIM 레지스트리 v0 (25/40)
- [ ] 브라우저 데모 (`.eml` 드래그 → 증명 → 검증)
- [ ] 실제 학생 메일로 레지스트리 셀렉터 검증
- [ ] 익명 집합 모드 (대학명도 숨김), 비밀값 기반 nullifier
- [ ] 성인 인증: 전자여권 NFC (ICAO 서명)
- [ ] 자격·소속 인증: 정부24 전자증명서 서명

## License

MIT

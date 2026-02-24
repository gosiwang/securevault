# 🔐 SecureVault

**Linux 환경의 C 기반 AES-256 암호키 관리 CLI 도구**

---

## 📋 프로젝트 개요

`securevault`는 Linux 시스템 환경에서 암호 키를 안전하게 생성·저장·관리하고 파일을 암호화/복호화할 수 있는 CLI 도구입니다. 자사 암호키 관리 솔루션 백엔드 개발에서 요구되는 **C 시스템 프로그래밍**, **OpenSSL 암호화 라이브러리**, **POSIX 파일 시스템 API**, **멀티스레드 프로그래밍** 역량을 직접 구현하였습니다.

---

## 🛠️ 기술 스택

| 분야 | 기술 |
|------|------|
| 언어 | C (C11 표준) |
| 플랫폼 | Linux (POSIX) |
| 암호화 | OpenSSL EVP API (AES-256-CBC, RSA-2048) |
| 멀티스레딩 | POSIX pthread |
| 빌드 | Makefile / GCC |

---

## 🏗️ 프로젝트 구조

```
securevault/
├── src/
│   ├── main.c        # CLI 진입점 (getopt_long 인자 파싱)
│   ├── keygen.c/.h   # AES-256 / RSA-2048 키 생성 (OpenSSL RAND, EVP)
│   ├── crypto.c/.h   # AES-256-CBC 파일 암호화/복호화 (IV 자동 처리)
│   ├── storage.c/.h  # POSIX 기반 키 파일 저장/로드 (chmod 600)
│   └── logger.c/.h   # pthread 링 버퍼 비동기 로거
├── tests/
│   └── test_crypto.c # 유닛 테스트 (6개 테스트 케이스)
└── Makefile
```

---

## ⚙️ 핵심 구현 내용

### 1. AES-256-CBC 파일 암호화
- OpenSSL `EVP_EncryptInit_ex` / `DecryptFinal_ex` 사용
- `RAND_bytes()`로 생성한 16바이트 랜덤 IV를 암호문 앞에 prepend
- 스트리밍 방식으로 대용량 파일 처리 가능

### 2. RSA-2048 키 쌍 생성
- OpenSSL `EVP_PKEY_keygen` 사용
- Private/Public 키를 DER 바이너리 형식으로 직렬화 후 저장

### 3. 보안 키 저장소
- `~/.securevault/keys/` 디렉터리에 키 파일 저장
- `open(O_CREAT, 0600)` / `chmod(0600)` 으로 소유자 전용 권한 강제
- 메타데이터(ID, 타입, 생성시각, 크기)를 별도 `.meta` 파일로 관리

### 4. pthread 비동기 로거
- 링 버퍼(Ring Buffer) 기반 로그 큐 (`LOG_QUEUE_SIZE = 256`)
- 별도 백그라운드 스레드가 큐에서 꺼내 파일에 기록
- `pthread_mutex` + `pthread_cond_wait`로 생산자-소비자 패턴 구현

---

## 🚀 빌드 및 실행

### 사전 요구사항

```bash
sudo apt update
sudo apt install -y gcc libssl-dev make
```

### 빌드

```bash
make
```

### 사용 예시

```bash
# 1. AES-256 키 생성
./securevault keygen --type aes

# 2. 키 목록 조회
./securevault list

# 3. 키 상세 정보
./securevault info --key <KEY_ID>

# 4. 파일 암호화 (→ secret.txt.enc 생성)
echo "민감한 데이터입니다" > secret.txt
./securevault encrypt --key <KEY_ID> --file secret.txt

# 5. 파일 복호화 (→ secret.txt.dec 생성)
./securevault decrypt --key <KEY_ID> --file secret.txt.enc

# 6. 복호화 결과 확인
cat secret.txt.dec
```

### 테스트 실행

```bash
make test
```

```
╔═══════════════════════════════════════╗
║   SecureVault — Unit Test Suite       ║
╚═══════════════════════════════════════╝

  AES-256 key generation                   ✓ PASS
  UUID v4 uniqueness (1000 IDs)            ✓ PASS
  AES-256-CBC encrypt → decrypt round-trip ✓ PASS
  Wrong key decryption → returns error     ✓ PASS
  Key storage: save and load               ✓ PASS
  Key storage: list returns results        ✓ PASS

─────────────────────────────────────────
Results: 6 passed, 0 failed
```

---

## 🔒 보안 설계 원칙

- **키 파일 권한**: `chmod 600` — 소유자 외 접근 불가
- **IV 랜덤 생성**: 매 암호화마다 `RAND_bytes()`로 새 IV 생성 → IV 재사용 공격 방어
- **메모리 보호**: 사용 후 키 포인터 즉시 `free()` 및 `NULL` 초기화
- **오류 처리**: 모든 OpenSSL 함수 반환값 검사, 실패 시 즉시 자원 해제

---

## 📝 개발 기간 및 환경

- **개발 기간**: 2026.02
- **환경**: WSL2 (Ubuntu 22.04) + GCC 11 + OpenSSL 3.x
- **언어**: C (C11)

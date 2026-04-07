# 🛡️ Rust-TPM
**SSD 탈취 방지를 위한 TPM 기반 키 관리 시스템입니다.**  
---
## 🏗 아키텍처 (Architecture)
```mermaid
graph TD
    A([User / Boot Process]) --> B[Rust-TPM CLI]
    B --> C[TSS ESAPI Layer]
    C --> D[Hardware TPM 2.0]
    D -- Seal / Unseal --> E[(Key Data)]
    E -- Decrypt --> F[LUKS Encrypted Volume]
```
---
## 🛠 해결한 문제 (Problem Solving)
### 1. 시스템 환경 변화 시 부팅 불가 현상 완화
- **문제**: 커널 업데이트 등 시스템 환경이 변할 때 완전 엄격한 PCR 정책에 키가 묶여있으면 볼륨 복호화가 실패해 부팅이 안 됩니다.
- **사고**: 보안을 위해 높은 수준의 검증은 필수지만, 가용성을 심각하게 해쳐서는 안 된다고 판단하여 폴백(Fallback) 구조를 고려했습니다.
- **해결**: 키를 푸는(Unseal) 과정에서 `PcrPolicy::Strong`으로 먼저 검증하고, 실패 시 `PcrPolicy::Weak`로 재시도하는 로직을 적용해 안정성을 크게 높였습니다.
---
## ✨ 주요 기능 (Key Features)
- **Key Sealing**: 플랫폼 설정 상태(PCR)를 기준으로 암호화 키를 TPM 장치에 안전하게 바인딩합니다.
- **Key Unsealing**: 현재 시스템이 검증된 상태일 때만 TPM에서 키를 복호화하여 볼륨 접근을 허용합니다.
- **LUKS Reseal 처리**: `rust-tpm-reseal` 스크립트를 통해 볼륨의 암호키를 갱신 및 재투입할 수 있도록 돕습니다.
---
## 🛠 기술 스택 (Tech Stack)
- **Languages**: Rust, Shell Script
- **Frameworks/Libs**: tss-esapi, anyhow, clap
- **Infra/Tools**: TPM 2.0, LUKS(cryptsetup), Cargo
---
## 💡 성장 및 향후 계획
- **배운 점**: 하드웨어 TPM 모듈과 소통하는 코드를 작성하며, OS 부팅 과정과 밀접하게 닿아있는 저수준 보안 아키텍처에 대한 뷰를 넓힐 수 있었습니다.
- **향후 계획**: 다양한 리눅스 배포판에서 수월하게 사용할 수 있도록 데비안 패키징(.deb) 스크립트를 강화할 예정입니다.
---
## 🛠 빌드 및 테스트

### 1. 빌드 (Build)
Cargo를 사용하여 프로젝트를 빌드합니다.
```sh
cargo build --release
```
### 2. 테스트 및 실행 (Test & Run)
하드웨어 TPM이 있는 환경에서 다음과 같이 기능을 테스트할 수 있습니다.
- **컴파일 확인**:
  ```sh
  cargo check
  ```
- **봉인 테스트 (Seal)**:
  ```sh
  # 임의의 키 파일 생성 후 TPM에 봉인
  echo "test-key" > mykey.txt
  cargo run -- seal --weak --key-file mykey.txt
  ```
- **해제 테스트 (Unseal)**:
  ```sh
  # TPM으로부터 키 해제 (표준 출력으로 확인)
  cargo run -- unseal
  ```
- **전체 프로세스 테스트 (Reseal 스크립트)**:
  실제 LUKS 볼륨이 구성된 환경에서 다음 스크립트를 통해 전체 흐름을 테스트할 수 있습니다.
  ```sh
  sudo ./rust-tpm-reseal
  ```

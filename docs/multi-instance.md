# 다중 instance와 다중 replica

`dilion.WithInstanceResolver`로 서버 하나가 여러 instance(워크스페이스마다 DB 하나)를
서비스할 때의 용량, 연결, replica 동작을 정리합니다. instance 수에 코드상 상한은 없고,
실제 한계는 PostgreSQL 연결 수입니다.

## 연결 수

- 요청을 처리하는 instance는 `replica 수 × 풀의 MaxConns`까지 연결을 씁니다. pgx 기본값은
  4와 CPU 수 중 큰 값이므로 resolver에서 직접 정하세요. 1도 동작합니다.
- 할 일이 없는 instance는 연결이 필요 없습니다. 다만 닫는 것은 풀이므로
  `MaxConnIdleTime`을 1분 정도로 줄이세요. pgx 기본값 30분으로는 유휴 방문
  간격(1시간)의 절반 동안 연결이 남습니다.
- 백그라운드 작업이 동시에 다루는 instance는 replica마다 유지보수 16개, 외부 전달
  16개까지입니다(`WithWorkerConcurrency`).
- resolver는 유휴 풀을 닫고 나중에 새로 열거나, instance를 다른 서버로 옮길 수 있습니다.
  `Pool`은 사용할 때마다 호출되고, 풀이 바뀌면 `KMS`도 다시 호출됩니다. 막 쓰려던 문장은
  실패하므로 한동안 쓰지 않은 풀만 닫으세요. 메트릭 수집은 닫힌 풀을 다시 열지 않습니다.

## 인증 API의 주소

`DILION_AUTH_API_EXTERNAL_URL`은 **default instance에만** 적용됩니다. 주소 하나로는 요청이 어느
instance의 것인지 알 수 없기 때문입니다. 나머지 instance는 `WithAuthSettingsSource`에서 자기
주소를 돌려주어야 합니다.

```go
&dilion.AuthSettings{
	SiteURL:        "https://a.example.com",             // 앱 주소
	APIExternalURL: "https://api.a.example.com/auth/v1", // 인증 API 주소, /auth/v1까지 포함
}
```

| 만드는 주소 | 값 | `APIExternalURL`이 없는 instance |
| --- | --- | --- |
| 메일 링크 | `APIExternalURL` + `/verify` | 500, 메일을 보내지 않음 |
| `send_email` 훅의 `site_url` | `APIExternalURL` | 재인증 메일만 빈 값으로 호출 |
| SAML EntityID와 ACS | `APIExternalURL` 아래 | 500 |
| OIDC issuer (JWT issuer가 없을 때) | `APIExternalURL` | 500 |
| 저장된 커스텀 provider의 콜백 | `APIExternalURL` + `/callback` | 요청이 들어온 호스트의 `/callback` |

코드로 정의한 provider(`WithProviderSource`)의 콜백은 이 값과 관계없이 요청이 들어온 호스트를
따릅니다.

값을 바꾸면 SAML EntityID와 provider 콜백도 바뀌므로, 먼저 IdP 쪽 등록을 확인하세요.

## PgBouncer

`DILION_DSN`에 transaction 모드 주소를 그대로 쓸 수 있습니다. prepared statement 때문에 다음 중
하나가 필요하며, 둘 다 없으면 서버는 뜨지만 요청이 실패합니다.

- PgBouncer 1.21 이상에서 `max_prepared_statements`를 켭니다(예: 200).
- DSN에 `default_query_exec_mode=cache_describe`를 붙입니다. `exec`와 `simple_protocol`은
  JSON 인자를 인코딩하지 못하므로 쓰지 마세요.

### 마이그레이션 연결

서버가 시작할 때 실행하는 마이그레이션도 transaction 모드로 동작합니다. 그래도 직접
연결하려면 `DILION_MIGRATION_DSN`(임베더는 instance별로 정하는 `WithMigrationDSN`)을
지정하세요. 마이그레이션 동안만 연결하며, 지정하지 않으면 `DILION_DSN`을 씁니다. 풀러의 쿼리
시간 제한을 피하거나, 서버 역할에서 스키마 변경 권한을 뺄 때 유용합니다.

- 두 DSN은 같은 데이터베이스를 가리켜야 합니다.
- 역할이 다르면 테이블은 마이그레이션 역할의 소유가 됩니다. 첫 마이그레이션 전에 아래를
  실행하면 이후 버전이 추가할 테이블에도 적용됩니다. 테이블에 RLS가 켜져 있어 서버 역할에는
  `bypassrls`도 필요합니다.

  ```sql
  -- migrator: 마이그레이션 역할, app: 서버 역할
  alter role app bypassrls;
  alter default privileges for role migrator grant usage on schemas to app;
  alter default privileges for role migrator grant select, insert, update, delete on tables to app;
  alter default privileges for role migrator grant usage, select on sequences to app;
  ```

  이미 있는 테이블에는 적용되지 않으므로, 운영 중인 DB라면 기존 스키마·테이블·시퀀스에도
  같은 권한을 주세요.

v0.0.7 이하는 마이그레이션 잠금이 세션 단위라 PgBouncer를 거치면 잠금이 서버 연결에 남을 수
있습니다. 업그레이드한 서버가 시작 중에 멈춰 있으면 PgBouncer 관리 콘솔에서 `RECONNECT`를
실행해 남은 잠금을 푸세요.

## 백그라운드 작업의 주기

instance마다 도는 poller는 없습니다. 공용 스케줄러가 방문할 때마다 다음 할 일의 시각을 DB에
묻고, 그때 다시 방문합니다.

| 상태 | 다음 방문 |
| --- | --- |
| 처리할 일이 남음 | `WithPrivacyWorkerIntervals`의 poll (기본 30초) |
| 예정된 일이 있음 (삭제 유예, 재확인, 재시도) | 그 시각 |
| 할 일이 없음 | `WithPrivacyIdleInterval` (기본 1시간) |
| 방문 실패 | poll 간격부터 두 배씩, 최대 5분 |

같은 서버로 들어온 요청은 스케줄러를 바로 깨웁니다. 유휴 간격은 다른 replica가 일을 남긴 채
죽었거나 DB에 직접 써 넣은 일이 발견되기까지의 최대 시간입니다. 만료된 인증 행 정리는
`DILION_AUTH_DB_CLEANUP_INTERVAL`로 시작해, 지울 것이 없으면 유휴 간격까지 늘어납니다.

## replica 사이의 조율

모든 replica가 모든 instance의 작업을 실행하며, 각 작업은 DB에서 먼저 점유합니다.

| 작업 | 점유 방식 | 실행한 replica가 죽으면 |
| --- | --- | --- |
| 삭제 파이프라인 | 요청 행의 lease (2분, 실행 중 갱신) | lease 만료 후 이어서 실행 |
| outbox | 이벤트 행의 lease (2분) | lease 만료 후 재실행 |
| webhook·커넥터 전달 | 작업 행의 `running` 상태와 시도 번호 | 10분 뒤 재시도 |
| 동의 재확인 알림 | 트랜잭션 잠금 후 재확인 | 롤백되어 다음 방문에 실행 |
| 보존 기간·인증 정리 | `for update skip locked`, 멱등 삭제 | 다음 방문에 실행 |
| 마이그레이션 | 파일마다 트랜잭션 advisory lock | 롤백되어 다음 시작 때 실행 |

- 전달은 **최소 한 번**입니다. 응답을 받은 뒤 기록하기 전에 죽으면 다시 보냅니다. 받는 쪽은
  `Idempotency-Key` 헤더(커넥터는 `TaskID`)로 중복을 걸러야 합니다. 커넥터 호출은 8분이
  지나면 context가 취소됩니다.
- 훅도 정상 상황에서는 한 번 실행되지만, 도중에 죽은 작업을 이어받으면 다시 실행됩니다.
- 요청 rate limit은 프로세스 메모리에 있어 replica마다 따로 셉니다. 전체 한도는 설정값의
  replica 배이므로, 엄격한 한도가 필요하면 ingress에서 제한하세요.

## instance 제거

1. resolver의 `List`에서 뺍니다.
2. 모든 replica에서 `Server.RemoveInstance(ctx, id)`를 호출합니다. 진행 중인 작업을 멈추고
   끝날 때까지 기다립니다. 호출하지 않아도 1분 안에 스스로 멈춥니다.
3. 풀을 닫고 DB를 삭제합니다.

JWT 키, 정책, PII 필드 정의를 바꿨을 때도 `RemoveInstance`를 호출하면 재시작 없이
반영됩니다.

## 업그레이드

`0204_worker_leases.sql`은 lease 열을 추가합니다. 이전 버전은 lease를 모르고 advisory lock만
보므로, 두 버전이 함께 도는 rolling 배포 동안에는 같은 삭제 요청을 양쪽이 처리할 수 있습니다.
각 단계는 멱등이라 결과는 같지만 훅이 두 번 실행될 수 있습니다. 이것이 문제라면 이전 버전을
모두 멈춘 뒤 새 버전을 시작하세요.

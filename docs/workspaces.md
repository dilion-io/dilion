# DB 하나로 여러 workspace 운영

한 계정이 여러 workspace(개인, 회사 A, 회사 B)에 속하고, workspace마다 세션을 따로 갖는 기능입니다.
DB를 나누지 않으며 `/auth/v1`의 기존 응답과 `auth.*` 스키마는 바뀌지 않습니다.

`DILION_AUTH_WORKSPACES_ENABLED=true`로 켭니다. 기본은 꺼짐이고, 꺼져 있으면 `/workspace/v1`은 404입니다.

**모든 replica를 이 기능이 있는 버전으로 올린 뒤에 켜세요.** 이전 버전이나 꺼진 replica가 workspace
세션을 갱신하면 토큰에서 workspace 정보가 빠지고, 이전 버전은 계정을 soft delete할 때 멤버십을 남깁니다.

## DB를 나누는 방식과의 선택

| | DB 하나 (이 문서) | workspace마다 instance ([다중 instance](multi-instance.md)) |
| --- | --- | --- |
| 데이터 격리 | 앱의 RLS 정책 | DB와 JWT 키가 분리됨 |
| 프로필, 동의, 감사, 파기 | 계정 단위로 공유 | workspace마다 따로 |
| workspace 추가 비용 | 행 하나 | DB 하나 |

회사별 암호화 키나 개인정보 파기 분리가 필요하면 instance를 나누세요.

## 흐름

1. 로그인은 평소와 같습니다. 이 토큰에는 workspace 정보가 없습니다.
2. `POST /workspace/v1/workspaces/{id}/sessions`로 workspace에 들어가면 새 세션을 받습니다.
3. 새 세션의 access token에는 `workspace_id`와 `workspace_role`이 들어 있습니다. 갱신은 기존
   `/auth/v1/token`이 하며, 그때 역할도 최신 값으로 바뀝니다.

```ts
const { data } = await supabase.auth.getSession()
const res = await fetch(`/workspace/v1/workspaces/${id}/sessions`, {
  method: 'POST',
  headers: { Authorization: `Bearer ${data.session.access_token}` },
})

// workspace마다 저장 위치가 다른 클라이언트를 쓰면 여러 workspace를 동시에 열 수 있습니다.
const workspace = createClient(url, anonKey, { auth: { storageKey: `ws-${id}` } })
await workspace.auth.setSession(await res.json())
```

새 세션은 원래 로그인의 연장입니다. 로그인 시각(`SESSIONS_TIMEBOX` 기준)과 MFA 상태를 그대로
물려받으므로, workspace에 들어가는 것으로 세션 수명이 늘어나지 않습니다. 원래 세션은 그대로
남습니다.

`/workspace/v1`은 CORS 헤더를 보내지 않습니다. 브라우저에서 호출하려면 앱과 같은 origin으로
프록시하세요. 그때는 `WithTrustedProxies`도 설정해야 합니다. 설정하지 않으면 모든 사용자가 프록시
주소 하나로 보여, 진입과 토큰 갱신의 요청 한도를 함께 씁니다.

## RLS

JWT 키는 모든 workspace가 함께 씁니다. **workspace 데이터를 담은 모든 테이블의 정책이
`workspace_id`를 검사해야 합니다.** 빠뜨린 테이블은 다른 workspace 사용자에게 보입니다.

```sql
alter table public.documents enable row level security;

-- 격리: restrictive 정책은 다른 정책이 무엇을 허용하든 항상 함께 적용됩니다.
create policy workspace_only on public.documents as restrictive to authenticated
  using      (workspace_id = (select auth.jwt() ->> 'workspace_id'))
  with check (workspace_id = (select auth.jwt() ->> 'workspace_id'));

-- 허용: 격리 안에서 누가 무엇을 할 수 있는지 정합니다.
create policy members_all on public.documents to authenticated using (true) with check (true);
```

격리 정책에 `as restrictive`를 빼면 기존 정책과 OR로 합쳐집니다. 예를 들어 `auth.uid() = owner_id`
정책이 이미 있으면 다른 workspace에서 만든 본인 문서가 보입니다.

- `workspace_role`은 토큰을 갱신할 때 바뀝니다. 강등된 사용자도 토큰이 만료될 때까지 RLS에서는 이전
  역할입니다. Dilion API는 항상 현재 역할로 판단합니다.
- MFA 없이 로그인한 세션도 workspace에 들어갈 수 있습니다. MFA를 강제하려면 정책에서
  `(select auth.jwt() ->> 'aal') = 'aal2'`도 검사하세요.

기능을 켜면 두 claim 이름은 예약됩니다. `TokenClaims`, `custom_access_token` 훅이 넣은 값은
버려지고, OAuth 앱의 토큰에는 들어가지 않습니다. `user_metadata`에 있는 같은 이름의 값은 사용자가
직접 바꿀 수 있으므로 정책에 쓰지 마세요.

## 역할과 권한

| | OWNER | ADMIN | MEMBER |
| --- | --- | --- | --- |
| 멤버 목록 | O | O | |
| MEMBER 제거, 로그아웃 | O | O | |
| OWNER·ADMIN 제거, 로그아웃 | O | | |
| 역할 변경 | O | | |
| 본인 로그아웃, 나가기 | O | O | O |

- 해당 workspace의 세션으로 호출해야 합니다. 다른 workspace의 역할은 인정하지 않습니다.
- MFA를 등록한 사용자는 MFA를 거친 세션이어야 합니다.
- 마지막 OWNER는 나가거나 강등될 수 없습니다(409).
- workspace 만들기·삭제, 멤버 추가는 `workspaces.manage` 권한이 있는 운영자나 앱 백엔드의 일입니다.
  초대 메일과 수락 화면은 앱에서 만들고, 수락 후 `POST .../members`를 호출하세요.
- **`workspaces.manage`는 모든 workspace의 데이터에 접근할 수 있는 권한과 같습니다.** 아무 계정이나
  아무 workspace의 OWNER로 추가할 수 있기 때문입니다. 백엔드의 API key에만 담고, 그 key는 다른
  권한과 나누세요.
- **workspace 관리자에게 `users.admin`을 주지 마세요.** 모든 계정을 관리하는 권한입니다.

## 세션 끝내기

| 하고 싶은 일 | 호출 | 범위 |
| --- | --- | --- |
| workspace에서 로그아웃시키기 | `POST /workspace/v1/workspaces/{id}/members/{userId}/logout` | 그 workspace 세션 |
| workspace에서 내보내기 | `DELETE /workspace/v1/workspaces/{id}/members/{userId}` | 그 workspace 세션과 멤버십 |
| workspace에서 나가기 | workspace 세션으로 `POST /auth/v1/logout?scope=local` | 그 세션 하나 |
| 모든 곳에서 로그아웃 | `POST /auth/v1/logout`, `DELETE /auth/v1/admin/users/{id}/sessions` | 계정의 모든 세션 |

- `supabase.auth.signOut()`의 기본값은 모든 곳에서 로그아웃입니다. workspace에서만 나가려면
  `signOut({ scope: 'local' })`을 쓰세요.
- 로그인 세션을 `local`로 끝내면 그 로그인에서 들어간 workspace 세션도 끝납니다. 다른 기기의 로그인은
  그대로입니다. refresh token이 도난된 것으로 감지됐을 때도 같은 범위가 끝납니다.
- 로그인 세션을 오래 쓰지 않아 만료된 경우에는 workspace 세션이 계속됩니다.
- Dilion API는 끝난 세션의 토큰을 바로 거부합니다. PostgREST처럼 서명만 검사하는 서버는 access
  token이 만료될 때까지(기본 1시간) 받아들입니다. 더 빨리 끊으려면 `DILION_AUTH_JWT_EXP`를
  줄이세요.
- 계정을 삭제하거나 파기하면 멤버십도 사라집니다. 마지막 OWNER였다면 운영자가 새 OWNER를 추가해야
  합니다.
- `DILION_AUTH_SESSIONS_SINGLE_PER_USER`는 workspace마다 하나씩으로 적용됩니다. 새 로그인에 밀려난
  로그인으로는 workspace에 들어갈 수 없습니다.

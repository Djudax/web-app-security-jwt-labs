# Web-application security — JWT labs (Spring Security)

Spring Boot 3 + Spring Security 6 + JJWT. Stateless JWT authentication, role/authority based access and an audit log.

## Run
```
mvn spring-boot:run        # requires JDK 21
```
Server: `http://localhost:8080`. Postman collection: [`postman/JWT-Security-Lab.postman_collection.json`](postman/JWT-Security-Lab.postman_collection.json).

## Users
| user | password | authorities |
|---|---|---|
| user | user123 | ROLE_USER, READ_PROFILE |
| manager | manager123 | ROLE_MANAGER, READ_PROFILE, READ_REPORTS |
| admin | admin123 | ROLE_ADMIN, READ_PROFILE, READ_REPORTS, MANAGE_USERS, READ_AUDIT |
| auditor | auditor123 | ROLE_AUDITOR, READ_AUDIT |

## Endpoints
| method | route | access |
|---|---|---|
| POST | /api/auth/login | public, returns JWT |
| GET | /api/public/hello | public |
| GET | /api/user/profile | READ_PROFILE |
| GET | /api/manager/reports | READ_REPORTS |
| GET | /api/admin/dashboard | ROLE_ADMIN |
| DELETE | /api/admin/users/{username} | ROLE_ADMIN |
| GET | /api/audit?username=&type=&limit= | READ_AUDIT |
| GET | /api/audit/{id} | READ_AUDIT |
| GET | /api/audit/stats | READ_AUDIT |
| GET | /api/audit/me | any authenticated user (own notes) |

Audit event types: `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `ACCESS_GRANTED`, `ACCESS_DENIED`, `UNAUTHORIZED`, `TOKEN_INVALID`.

## Task 9 — JWT Impl (10 screenshots)
| # | request | result |
|---|---|---|
| 1 | Login as user | 200 + JWT |
| 2 | Login with wrong password | 401 |
| 3 | USER → /api/user/profile | 200 |
| 4 | USER → /api/manager/reports | 403 |
| 5 | MANAGER → /api/manager/reports | 200 |
| 6 | MANAGER → /api/admin/dashboard | 403 |
| 7 | ADMIN → /api/admin/dashboard | 200 |
| 8 | ADMIN → DELETE /api/admin/users/user | 200 |
| 9 | No JWT → /api/user/profile | 401 |
| 10 | Login as admin | 200 + JWT |

![](screenshots/task09-jwt-impl/01-login-user-200.jpg)
![](screenshots/task09-jwt-impl/02-login-wrong-password-401.jpg)
![](screenshots/task09-jwt-impl/03-user-profile-200.jpg)
![](screenshots/task09-jwt-impl/04-user-manager-reports-403.jpg)
![](screenshots/task09-jwt-impl/05-manager-reports-200.jpg)
![](screenshots/task09-jwt-impl/06-manager-admin-dashboard-403.jpg)
![](screenshots/task09-jwt-impl/07-admin-dashboard-200.jpg)
![](screenshots/task09-jwt-impl/08-admin-delete-user-200.jpg)
![](screenshots/task09-jwt-impl/09-no-jwt-401.jpg)
![](screenshots/task09-jwt-impl/10-login-admin-200.jpg)

## Task 10 — JWT Audit (5 requests)
| # | request |
|---|---|
| 1 | AUDITOR → GET /api/audit?limit=20 (all notes) |
| 2 | AUDITOR → GET /api/audit?type=ACCESS_DENIED |
| 3 | AUDITOR → GET /api/audit?username=manager |
| 4 | ADMIN → GET /api/audit/stats |
| 5 | USER → GET /api/audit/me (own notes) |

![](screenshots/task10-jwt-audit/01-auditor-all-audit-notes.jpg)
![](screenshots/task10-jwt-audit/02-auditor-filter-access-denied.jpg)
![](screenshots/task10-jwt-audit/03-auditor-filter-by-user.jpg)
![](screenshots/task10-jwt-audit/04-admin-audit-stats.jpg)
![](screenshots/task10-jwt-audit/05-user-own-audit-notes.jpg)

# P1 — Auth Service

Express + PostgreSQL auth backend for the encrypted chat project.

## What's implemented

| Endpoint | Description |
|---|---|
| `POST /api/auth/register` | Hash password with bcrypt (12 rounds), store RSA public key, audit log |
| `POST /api/auth/login` | Verify password, return signed JWT, audit log |
| `GET /api/users/:id/pubkey` | Return stored public key (JWT required) |
| `GET /health` | Liveness probe |

**Middleware**
- `verifyJWT` — validates `Authorization: Bearer <token>`, attaches `req.user`
- `requireRole(...roles)` — RBAC guard, used after `verifyJWT`

**Models**
- `User` — id (UUID), username, passwordHash, publicKey, role (user|admin)
- `AuditLog` — id, userId (nullable), event, ip, meta (JSONB), timestamp

Every auth event writes to `audit_log` via `AuditLog.record()` (fire-and-forget, never throws).

---

## Quick start

```bash
cp .env.example .env   # fill in DB_* and JWT_SECRET
npm install
npm run dev            # nodemon on :3001
```

In production, run DB migrations instead of `sequelize.sync`:
```bash
NODE_ENV=production node src/index.js
```

---

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `DB_HOST` | ✅ | Postgres host (from P4) |
| `DB_PORT` | ✅ | Postgres port (default 5432) |
| `DB_NAME` | ✅ | Database name |
| `DB_USER` | ✅ | DB user |
| `DB_PASSWORD` | ✅ | DB password — **use KMS-encrypted value** |
| `JWT_SECRET` | ✅ | ≥32-char random string — **use KMS-encrypted value** |
| `JWT_EXPIRES_IN` | optional | Token lifetime (default `1h`) |
| `PORT` | optional | HTTP port (default `3001`) |
| `NODE_ENV` | optional | `development` / `production` / `test` |

---

## DB schema (applied by `sequelize.sync` in dev; use migrations in prod)

```sql
-- users
CREATE TABLE users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username      VARCHAR(64) UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  public_key    TEXT NOT NULL,        -- base64 RSA-OAEP 2048, from P2
  role          VARCHAR(10) NOT NULL DEFAULT 'user',
  created_at    TIMESTAMPTZ,
  updated_at    TIMESTAMPTZ
);

-- audit_log
CREATE TABLE audit_log (
  id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id   UUID REFERENCES users(id) ON DELETE SET NULL,
  event     VARCHAR(64) NOT NULL,
  ip        VARCHAR(45),
  meta      JSONB,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX ON audit_log (user_id);
CREATE INDEX ON audit_log (event);
CREATE INDEX ON audit_log (timestamp);
```

---

## Tests

```bash
npm test   # 25 tests, no real DB needed (models are mocked)
```

---

## Interface contracts with other teams

### → P2 (Crypto)
- `/register` accepts `publicKey: string` — must be a **base64-encoded RSA-OAEP 2048 public key** produced by P2's `exportPublicKey()`.
- `/users/:id/pubkey` returns `{ publicKey: string }` in the same base64 format that P2's `importPublicKey()` expects.

### → P3 (Chat)
- `/register` + `/login` return the JWT that P3 stores in memory and sends as `Authorization: Bearer <token>` on WebSocket upgrade and REST calls.
- `/users/:id/pubkey` is called by P3 before encrypting a message to a recipient.

### → P4 (Infra)
- Needs `DB_*` + `JWT_SECRET` from the KMS-encrypted environment.
- Exports logs to stdout; P4 streams to CloudWatch.
- `/health` is the ALB / NGINX health check target.

---

## Postman

Import `P1-Auth.postman_collection.json`.  
Set the `baseUrl` collection variable to your server.  
Run **Register → Login** first; the Login test script auto-saves the JWT to `{{jwt}}`.

'use strict';

process.env.JWT_SECRET = 'test-secret-at-least-32-characters!!';
process.env.JWT_EXPIRES_IN = '15m';
process.env.NODE_ENV = 'test';

const request = require('supertest');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// ── Mock DB models so no real Postgres is needed ──────────────────────────

const mockUser = {
  id: 'aaaaaaaa-0000-0000-0000-000000000001',
  username: 'alice',
  passwordHash: bcrypt.hashSync('securePass1!', 1), // rounds=1 for speed
  publicKey: 'base64EncodedPublicKeyData==',
  role: 'user',
  createdAt: new Date('2025-01-01'),
};

jest.mock('../src/config/database', () => ({
  define: jest.fn(),
  authenticate: jest.fn().mockResolvedValue(undefined),
  sync: jest.fn().mockResolvedValue(undefined),
}));

jest.mock('../src/models/User', () => ({
  findOne: jest.fn(),
  findByPk: jest.fn(),
  create: jest.fn(),
}));

jest.mock('../src/models/AuditLog', () => ({
  record: jest.fn().mockResolvedValue(undefined),
}));

const User = require('../src/models/User');
const AuditLog = require('../src/models/AuditLog');
const authRouter = require('../src/routes/auth');

// Minimal express app for integration-style route tests
const app = express();
app.use(express.json());
app.set('trust proxy', false);
app.use('/api/auth', authRouter);
app.use('/api/users', authRouter);

// ── POST /api/auth/register ────────────────────────────────────────────────

describe('POST /api/auth/register', () => {
  beforeEach(() => jest.clearAllMocks());

  test('201 — creates user and returns safe fields', async () => {
    User.findOne.mockResolvedValue(null); // username not taken
    User.create.mockResolvedValue({ ...mockUser });

    const res = await request(app).post('/api/auth/register').send({
      username: 'alice',
      password: 'securePass1!',
      publicKey: 'base64EncodedPublicKeyData==',
    });

    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ id: mockUser.id, username: 'alice', role: 'user' });
    expect(res.body).not.toHaveProperty('passwordHash');
    expect(AuditLog.record).toHaveBeenCalledWith(expect.objectContaining({ event: 'REGISTER' }));
  });

  test('400 — missing username', async () => {
    const res = await request(app).post('/api/auth/register').send({
      password: 'securePass1!',
      publicKey: 'key==',
    });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/username/i);
  });

  test('400 — password too short', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: 'alice',
      password: 'short',
      publicKey: 'key==',
    });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/password/i);
  });

  test('400 — missing publicKey', async () => {
    const res = await request(app).post('/api/auth/register').send({
      username: 'alice',
      password: 'securePass1!',
    });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/publicKey/i);
  });

  test('409 — duplicate username', async () => {
    User.findOne.mockResolvedValue(mockUser); // already exists

    const res = await request(app).post('/api/auth/register').send({
      username: 'alice',
      password: 'securePass1!',
      publicKey: 'key==',
    });

    expect(res.status).toBe(409);
    expect(AuditLog.record).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'REGISTER_FAIL_DUPLICATE' })
    );
  });
});

// ── POST /api/auth/login ───────────────────────────────────────────────────

describe('POST /api/auth/login', () => {
  beforeEach(() => jest.clearAllMocks());

  test('200 — valid credentials return JWT', async () => {
    User.findOne.mockResolvedValue(mockUser);

    const res = await request(app).post('/api/auth/login').send({
      username: 'alice',
      password: 'securePass1!',
    });

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('token');

    // Token must be verifiable
    const decoded = jwt.verify(res.body.token, process.env.JWT_SECRET);
    expect(decoded).toMatchObject({ sub: mockUser.id, username: 'alice', role: 'user' });
    expect(AuditLog.record).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'LOGIN_SUCCESS' })
    );
  });

  test('401 — wrong password', async () => {
    User.findOne.mockResolvedValue(mockUser);

    const res = await request(app).post('/api/auth/login').send({
      username: 'alice',
      password: 'wrongPassword!',
    });

    expect(res.status).toBe(401);
    expect(AuditLog.record).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'LOGIN_FAIL' })
    );
  });

  test('401 — non-existent user (same response as wrong password)', async () => {
    User.findOne.mockResolvedValue(null);

    const res = await request(app).post('/api/auth/login').send({
      username: 'ghost',
      password: 'somePassword!',
    });

    expect(res.status).toBe(401);
    // Must not reveal whether the user exists
    expect(res.body.error).toBe('Invalid credentials');
  });

  test('400 — missing fields', async () => {
    const res = await request(app).post('/api/auth/login').send({ username: 'alice' });
    expect(res.status).toBe(400);
  });
});

// ── GET /api/users/:id/pubkey ──────────────────────────────────────────────

describe('GET /api/users/:id/pubkey', () => {
  const validToken = jwt.sign(
    { sub: mockUser.id, username: 'alice', role: 'user' },
    process.env.JWT_SECRET,
    { expiresIn: '1h' }
  );

  beforeEach(() => jest.clearAllMocks());

  test('200 — returns public key for authenticated user', async () => {
    User.findByPk.mockResolvedValue({
      id: mockUser.id,
      username: mockUser.username,
      publicKey: mockUser.publicKey,
    });

    const res = await request(app)
      .get(`/api/users/${mockUser.id}/pubkey`)
      .set('Authorization', `Bearer ${validToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      id: mockUser.id,
      username: 'alice',
      publicKey: mockUser.publicKey,
    });
    expect(AuditLog.record).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'PUBKEY_FETCH' })
    );
  });

  test('401 — no token', async () => {
    const res = await request(app).get(`/api/users/${mockUser.id}/pubkey`);
    expect(res.status).toBe(401);
  });

  test('404 — user not found', async () => {
    User.findByPk.mockResolvedValue(null);

    const res = await request(app)
      .get('/api/users/00000000-0000-0000-0000-000000000000/pubkey')
      .set('Authorization', `Bearer ${validToken}`);

    expect(res.status).toBe(404);
  });
});

// ── AuditLog.record ────────────────────────────────────────────────────────

describe('AuditLog.record is called on every auth event', () => {
  beforeEach(() => jest.clearAllMocks());

  const events = [
    {
      label: 'REGISTER',
      setup: () => { User.findOne.mockResolvedValue(null); User.create.mockResolvedValue(mockUser); },
      req: () => request(app).post('/api/auth/register').send({ username: 'bob', password: 'securePass1!', publicKey: 'key==' }),
      expectedEvent: 'REGISTER',
    },
    {
      label: 'REGISTER_FAIL_DUPLICATE',
      setup: () => User.findOne.mockResolvedValue(mockUser),
      req: () => request(app).post('/api/auth/register').send({ username: 'alice', password: 'securePass1!', publicKey: 'key==' }),
      expectedEvent: 'REGISTER_FAIL_DUPLICATE',
    },
    {
      label: 'LOGIN_SUCCESS',
      setup: () => User.findOne.mockResolvedValue(mockUser),
      req: () => request(app).post('/api/auth/login').send({ username: 'alice', password: 'securePass1!' }),
      expectedEvent: 'LOGIN_SUCCESS',
    },
    {
      label: 'LOGIN_FAIL',
      setup: () => User.findOne.mockResolvedValue(mockUser),
      req: () => request(app).post('/api/auth/login').send({ username: 'alice', password: 'wrong' }),
      expectedEvent: 'LOGIN_FAIL',
    },
  ];

  test.each(events)('writes $label audit entry', async ({ setup, req, expectedEvent }) => {
    setup();
    await req();
    expect(AuditLog.record).toHaveBeenCalledWith(
      expect.objectContaining({ event: expectedEvent })
    );
  });
});

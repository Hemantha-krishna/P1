'use strict';

const jwt = require('jsonwebtoken');

// Must set env before importing middleware
process.env.JWT_SECRET = 'test-secret-at-least-32-characters!!';

const { verifyJWT } = require('../src/middleware/auth');
const { requireRole } = require('../src/middleware/rbac');

// ── Helpers ────────────────────────────────────────────────────────────────

const makeRes = () => {
  const res = {};
  res.status = jest.fn().mockReturnValue(res);
  res.json = jest.fn().mockReturnValue(res);
  return res;
};

const signToken = (payload) =>
  jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' });

// ── verifyJWT ──────────────────────────────────────────────────────────────

describe('verifyJWT middleware', () => {
  test('rejects request with no Authorization header', () => {
    const req = { headers: {} };
    const res = makeRes();
    const next = jest.fn();

    verifyJWT(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ error: expect.any(String) }));
    expect(next).not.toHaveBeenCalled();
  });

  test('rejects malformed header (no Bearer prefix)', () => {
    const req = { headers: { authorization: 'Basic abc123' } };
    const res = makeRes();
    const next = jest.fn();

    verifyJWT(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  test('rejects invalid token', () => {
    const req = { headers: { authorization: 'Bearer not.a.valid.jwt' } };
    const res = makeRes();
    const next = jest.fn();

    verifyJWT(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  test('rejects expired token', () => {
    const token = jwt.sign(
      { sub: 'u1', username: 'alice', role: 'user' },
      process.env.JWT_SECRET,
      { expiresIn: -1 } // already expired
    );
    const req = { headers: { authorization: `Bearer ${token}` } };
    const res = makeRes();
    const next = jest.fn();

    verifyJWT(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ error: 'Token expired' }));
    expect(next).not.toHaveBeenCalled();
  });

  test('accepts valid token and attaches payload to req.user', () => {
    const payload = { sub: 'u1', username: 'alice', role: 'user' };
    const token = signToken(payload);
    const req = { headers: { authorization: `Bearer ${token}` } };
    const res = makeRes();
    const next = jest.fn();

    verifyJWT(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(req.user).toMatchObject({ sub: 'u1', username: 'alice', role: 'user' });
  });
});

// ── requireRole ────────────────────────────────────────────────────────────

describe('requireRole middleware', () => {
  test('returns 401 when req.user is not set', () => {
    const req = {};
    const res = makeRes();
    const next = jest.fn();

    requireRole('admin')(req, res, next);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });

  test('returns 403 when role does not match', () => {
    const req = { user: { sub: 'u1', role: 'user' } };
    const res = makeRes();
    const next = jest.fn();

    requireRole('admin')(req, res, next);

    expect(res.status).toHaveBeenCalledWith(403);
    expect(next).not.toHaveBeenCalled();
  });

  test('calls next when role matches', () => {
    const req = { user: { sub: 'u1', role: 'admin' } };
    const res = makeRes();
    const next = jest.fn();

    requireRole('admin')(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
  });

  test('accepts any role in the allow-list', () => {
    const req = { user: { sub: 'u1', role: 'user' } };
    const res = makeRes();
    const next = jest.fn();

    requireRole('user', 'admin')(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
  });
});

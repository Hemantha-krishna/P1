'use strict';

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');

const User = require('../models/User');
const AuditLog = require('../models/AuditLog');
const { verifyJWT } = require('../middleware/auth');

const router = express.Router();

// ── Helpers ────────────────────────────────────────────────────────────────

const getIp = (req) =>
  (req.headers['x-forwarded-for'] || req.socket?.remoteAddress || null)
    ?.split(',')[0]
    ?.trim() ?? null;

const BCRYPT_ROUNDS = 12;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';

// ── Rate limiters ──────────────────────────────────────────────────────────

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 min
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests — try again later' },
});

// ── POST /api/auth/register ────────────────────────────────────────────────

router.post('/register', authLimiter, async (req, res) => {
  const ip = getIp(req);
  const { username, password, publicKey } = req.body ?? {};

  // ── Input validation ────────────────────────────────────────
  if (!username || typeof username !== 'string') {
    return res.status(400).json({ error: 'username is required' });
  }
  if (!password || typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'password must be at least 8 characters' });
  }
  if (!publicKey || typeof publicKey !== 'string') {
    return res.status(400).json({ error: 'publicKey (base64) is required' });
  }

  try {
    // ── Duplicate check ─────────────────────────────────────
    const existing = await User.findOne({ where: { username: username.trim() } });
    if (existing) {
      await AuditLog.record({ event: 'REGISTER_FAIL_DUPLICATE', ip, meta: { username } });
      return res.status(409).json({ error: 'Username already taken' });
    }

    // ── Hash + persist ──────────────────────────────────────
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const user = await User.create({
      username: username.trim(),
      passwordHash,
      publicKey,
      role: 'user',
    });

    await AuditLog.record({ userId: user.id, event: 'REGISTER', ip });

    return res.status(201).json({
      id: user.id,
      username: user.username,
      role: user.role,
      createdAt: user.createdAt,
    });
  } catch (err) {
    // Sequelize validation errors surface here
    if (err.name === 'SequelizeValidationError') {
      return res.status(400).json({ error: err.errors.map((e) => e.message).join('; ') });
    }
    console.error('[register]', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// ── POST /api/auth/login ───────────────────────────────────────────────────

router.post('/login', authLimiter, async (req, res) => {
  const ip = getIp(req);
  const { username, password } = req.body ?? {};

  if (!username || !password) {
    return res.status(400).json({ error: 'username and password are required' });
  }

  try {
    const user = await User.findOne({ where: { username: username.trim() } });

    // Always run bcrypt.compare to prevent timing attacks (even on missing user)
    const dummyHash = '$2a$12$invalidhashpaddingtomatchlength000000000000000000000000';
    const passwordMatch = user
      ? await bcrypt.compare(password, user.passwordHash)
      : await bcrypt.compare(password, dummyHash).then(() => false);

    if (!user || !passwordMatch) {
      await AuditLog.record({
        userId: user?.id ?? null,
        event: 'LOGIN_FAIL',
        ip,
        meta: { username },
      });
      // Deliberate vague message to not leak whether username exists
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign(
      { sub: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: JWT_EXPIRES_IN }
    );

    await AuditLog.record({ userId: user.id, event: 'LOGIN_SUCCESS', ip });

    return res.status(200).json({ token, expiresIn: JWT_EXPIRES_IN });
  } catch (err) {
    console.error('[login]', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// ── GET /api/users/:id/pubkey ──────────────────────────────────────────────
// Protected — any authenticated user can fetch any other user's public key
// (needed by P3 to encrypt messages to a recipient).

router.get('/:id/pubkey', verifyJWT, async (req, res) => {
  const ip = getIp(req);
  const { id } = req.params;

  try {
    const user = await User.findByPk(id, {
      attributes: ['id', 'username', 'publicKey'],
    });

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    await AuditLog.record({
      userId: req.user.sub,
      event: 'PUBKEY_FETCH',
      ip,
      meta: { targetUserId: id },
    });

    return res.status(200).json({
      id: user.id,
      username: user.username,
      publicKey: user.publicKey,
    });
  } catch (err) {
    console.error('[pubkey]', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

module.exports = router;

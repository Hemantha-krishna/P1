'use strict';

require('dotenv').config();

const express = require('express');
const sequelize = require('./config/database');

// Models — must be imported to register associations
require('./models/User');
require('./models/AuditLog');

// Routes
const authRouter = require('./routes/auth');

const app = express();

// ── Global middleware ──────────────────────────────────────────────────────
app.use(express.json({ limit: '64kb' }));

// Attach real IP from proxies (set to your proxy count in production)
app.set('trust proxy', process.env.NODE_ENV === 'production' ? 1 : false);

// ── Routes ─────────────────────────────────────────────────────────────────
app.use('/api/auth', authRouter);

// Mount user pubkey endpoint under /api/users
// The route itself is defined in authRouter as /:id/pubkey
app.use('/api/users', authRouter);

// ── Health check ───────────────────────────────────────────────────────────
app.get('/health', (_req, res) => res.json({ status: 'ok' }));

// ── 404 ────────────────────────────────────────────────────────────────────
app.use((_req, res) => res.status(404).json({ error: 'Not found' }));

// ── Error handler ──────────────────────────────────────────────────────────
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  console.error('[unhandled]', err);
  res.status(500).json({ error: 'Internal server error' });
});

// ── Bootstrap ──────────────────────────────────────────────────────────────
const PORT = parseInt(process.env.PORT || '3001', 10);

const start = async () => {
  try {
    await sequelize.authenticate();
    console.log('[DB] connection established');

    // In dev, sync schema. In production run migrations instead.
    if (process.env.NODE_ENV !== 'production') {
      await sequelize.sync({ alter: true });
      console.log('[DB] schema synced');
    }

    app.listen(PORT, () => console.log(`[server] listening on :${PORT}`));
  } catch (err) {
    console.error('[startup] failed:', err);
    process.exit(1);
  }
};

start();

module.exports = app; // exported for tests

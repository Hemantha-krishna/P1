'use strict';

/**
 * requireRole(...roles) — Express middleware factory.
 * Must be used AFTER verifyJWT (depends on req.user).
 *
 * Usage:
 *   router.delete('/users/:id', verifyJWT, requireRole('admin'), handler)
 *   router.get('/profile',      verifyJWT, requireRole('user', 'admin'), handler)
 */
const requireRole = (...roles) => (req, res, next) => {
  if (!req.user) {
    return res.status(401).json({ error: 'Unauthenticated' });
  }
  if (!roles.includes(req.user.role)) {
    return res.status(403).json({
      error: `Forbidden — required role: ${roles.join(' | ')}`,
    });
  }
  next();
};

module.exports = { requireRole };

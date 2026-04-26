'use strict';

const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');
const User = require('./User');

const AuditLog = sequelize.define('AuditLog', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  userId: {
    type: DataTypes.UUID,
    allowNull: true, // null for failed login attempts (unknown user)
    field: 'user_id',
    references: { model: 'users', key: 'id' },
    onDelete: 'SET NULL',
  },
  event: {
    type: DataTypes.STRING(64),
    allowNull: false,
    comment: 'e.g. REGISTER, LOGIN_SUCCESS, LOGIN_FAIL, PUBKEY_FETCH',
  },
  ip: {
    type: DataTypes.STRING(45), // supports IPv6
    allowNull: true,
  },
  meta: {
    type: DataTypes.JSONB,
    allowNull: true,
    defaultValue: null,
    comment: 'Optional extra context (username attempted, error reason, etc.)',
  },
  timestamp: {
    type: DataTypes.DATE,
    allowNull: false,
    defaultValue: DataTypes.NOW,
  },
}, {
  tableName: 'audit_log',
  underscored: true,
  timestamps: false, // we manage `timestamp` ourselves
  indexes: [
    { fields: ['user_id'] },
    { fields: ['event'] },
    { fields: ['timestamp'] },
  ],
});

// Associations
User.hasMany(AuditLog, { foreignKey: 'user_id', as: 'auditLogs' });
AuditLog.belongsTo(User, { foreignKey: 'user_id', as: 'user' });

/**
 * Convenience helper — fire-and-forget audit write.
 * Never throws so a logging failure never kills a request.
 *
 * @param {object} opts
 * @param {string|null} opts.userId
 * @param {string} opts.event
 * @param {string|null} opts.ip
 * @param {object|null} opts.meta
 */
AuditLog.record = async ({ userId = null, event, ip = null, meta = null }) => {
  try {
    await AuditLog.create({ userId, event, ip, meta, timestamp: new Date() });
  } catch (err) {
    console.error('[AuditLog] write failed:', err.message);
  }
};

module.exports = AuditLog;

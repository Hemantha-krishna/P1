'use strict';

const { DataTypes } = require('sequelize');
const sequelize = require('../config/database');

const User = sequelize.define('User', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  username: {
    type: DataTypes.STRING(64),
    allowNull: false,
    unique: true,
    validate: {
      len: [3, 64],
      // alphanumeric + underscores only
      is: /^[a-zA-Z0-9_]+$/,
    },
  },
  passwordHash: {
    type: DataTypes.STRING,
    allowNull: false,
    field: 'password_hash',
  },
  publicKey: {
    type: DataTypes.TEXT,
    allowNull: false,
    field: 'public_key',
    comment: 'Base64-encoded RSA-OAEP 2048 public key (supplied by P2)',
  },
  role: {
    type: DataTypes.ENUM('user', 'admin'),
    allowNull: false,
    defaultValue: 'user',
  },
}, {
  tableName: 'users',
  underscored: true,
  timestamps: true,
});

module.exports = User;

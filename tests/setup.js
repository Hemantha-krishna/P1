'use strict';

process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'test-secret-at-least-32-characters!!';
process.env.JWT_EXPIRES_IN = '15m';
process.env.PORT = '3099';

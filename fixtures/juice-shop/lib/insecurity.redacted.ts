/*
 * Redacted pattern sample derived from OWASP Juice Shop lib/insecurity.ts (MIT).
 * The real file is materialized at pressure-test time from a Juice Shop checkout.
 */
import crypto from 'node:crypto'
import jwt from 'jsonwebtoken'

// Hardcoded RSA material (placeholder — not a real key)
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\nFIXTURE_PLACEHOLDER_NOT_A_REAL_KEY\n-----END RSA PRIVATE KEY-----'

export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })

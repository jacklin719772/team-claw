import { createHmac, timingSafeEqual } from 'crypto'

export interface SsoTicketPayload {
  v: number
  aud: string
  iss: string
  sub: string
  type: string
  tenantId: number | null
  role: string
  state: string
  iat: number
  exp: number
  jti: string
}

const CLOCK_SKEW_SEC = 30
const MAX_TTL_SEC = 300

function currentSecret(): string {
  return process.env.CLAW_SSO_SECRET || ''
}

function previousSecret(): string {
  return process.env.CLAW_SSO_SECRET_PREVIOUS || ''
}

function verifyWith(secret: string, body: string, signature: Buffer): boolean {
  const expected = createHmac('sha256', secret).update(body).digest()
  if (expected.length !== signature.length) return false
  return timingSafeEqual(expected, signature)
}

export function verifySsoTicket(
  ticket: string,
  nowSec = Math.floor(Date.now() / 1000),
): { ok: boolean; payload?: SsoTicketPayload; reason?: string } {
  const parts = String(ticket || '').split('.')
  if (parts.length !== 2) return { ok: false, reason: 'format' }

  const [body, signaturePart] = parts
  let payload: SsoTicketPayload
  let signature: Buffer
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf-8'))
    signature = Buffer.from(signaturePart, 'base64url')
  } catch {
    return { ok: false, reason: 'format' }
  }

  const secrets = [currentSecret(), previousSecret()].filter(Boolean)
  if (!secrets.length) return { ok: false, reason: 'config' }
  if (!secrets.some((secret) => verifyWith(secret, body, signature))) {
    return { ok: false, reason: 'signature' }
  }

  if (payload.v !== 1 || payload.aud !== 'claw') return { ok: false, reason: 'audience' }
  if (!process.env.CLAW_SSO_ISSUER || payload.iss !== process.env.CLAW_SSO_ISSUER) {
    return { ok: false, reason: 'issuer' }
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + CLOCK_SKEW_SEC) {
    return { ok: false, reason: 'iat' }
  }
  if (typeof payload.exp !== 'number' || payload.exp < nowSec - CLOCK_SKEW_SEC) {
    return { ok: false, reason: 'expired' }
  }
  if (payload.exp - payload.iat > MAX_TTL_SEC) return { ok: false, reason: 'ttl' }
  if (!payload.sub || !payload.role || !payload.jti || !payload.state) {
    return { ok: false, reason: 'payload' }
  }

  return { ok: true, payload }
}

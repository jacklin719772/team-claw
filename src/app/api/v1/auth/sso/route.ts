import { NextRequest, NextResponse } from 'next/server'
import { createHash, randomBytes } from 'crypto'
import bcryptjs from 'bcryptjs'
import { prisma } from '@/lib/db'
import { redis } from '@/lib/redis'
import { signAccessToken, signRefreshToken } from '@/lib/auth/jwt'
import { verifySsoTicket } from '@/lib/auth/sso-ticket'
import { auditLog } from '@/lib/audit'
import { Role } from '@/generated/prisma'

const PROVIDER = 'qrtalkie'
const STATE_RE = /^[A-Za-z0-9_-]{16,128}$/
const JTI_TTL_SEC = 120
const ALLOWED_ROLES = new Set(['SYSTEM_ADMIN', 'DEPT_ADMIN', 'USER'])

interface SaasIdentity {
  active?: boolean
  sub?: string
  role?: string
  tenantId?: number | null
  tenantName?: string
  name?: string
  email?: string
  accountEmail?: string
  reason?: string
}

function getClientIp(req: NextRequest): string {
  return (
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    req.headers.get('x-real-ip') ||
    '127.0.0.1'
  )
}

function isSecure(req: NextRequest): boolean {
  return req.headers.get('x-forwarded-proto') === 'https'
}

function isPrismaUniqueError(error: unknown): error is { code: string; meta?: { target?: string[] | string } } {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { code?: string }).code === 'P2002'
  )
}

function uniqueTarget(error: { meta?: { target?: string[] | string } }): string {
  const target = error.meta?.target
  return Array.isArray(target) ? target.join(',') : String(target || '')
}

function uniqueFields(error: { meta?: { target?: string[] | string }; message?: string }): string {
  return (uniqueTarget(error) + ' ' + String(error.message || '')).toLowerCase()
}

function emailCandidates(identity: SaasIdentity, sub: string): string[] {
  const list: string[] = []
  // Preferred identifier: SIP accounts map to <username>@<tenant sip domain>
  // (e.g. 10010001@sip.qrtalkie.cn); admins use their real email.
  const primary = String(identity.accountEmail || identity.email || '').trim()
  if (primary) list.push(primary)
  if (primary.includes('@') && identity.tenantId != null) {
    const at = primary.lastIndexOf('@')
    list.push(`${primary.slice(0, at)}.t${identity.tenantId}${primary.slice(at)}`)
  }
  const parts = sub.split(':')
  if (parts[0] === 'sip') list.push(`sip-${parts[1]}-${parts[2]}@sso.invalid`)
  else if (parts[0] === 'admin') list.push(`admin-${parts[1]}@sso.invalid`)
  return list
}

async function fetchIdentity(sub: string): Promise<SaasIdentity> {
  const base = process.env.SAAS_INTERNAL_URL
  if (!base) throw new Error('SAAS_INTERNAL_URL not configured')
  const url = `${base.replace(/\/+$/, '')}/api/internal/claw-identity?sub=${encodeURIComponent(sub)}`
  const response = await fetch(url, {
    headers: { 'x-internal-token': process.env.CLAW_INTERNAL_TOKEN || '' },
    signal: AbortSignal.timeout(4000),
    cache: 'no-store',
  })
  if (!response.ok) throw new Error(`identity http ${response.status}`)
  return (await response.json()) as SaasIdentity
}

async function ensureDepartment(identity: SaasIdentity, sub: string) {
  if (identity.role === 'SYSTEM_ADMIN') return null
  const where = {
    externalProvider_externalSubject: { externalProvider: PROVIDER, externalSubject: sub },
  }
  const existing = await prisma.department.findUnique({ where })
  if (existing) return existing

  const displayName = identity.name || sub
  const base = identity.tenantName ? `${identity.tenantName} / ${displayName}` : displayName
  const suffix = sub.split(':').slice(1).join('-')

  for (let attempt = 0; attempt < 4; attempt += 1) {
    const name = attempt === 0 ? base : `${base}（${suffix}${attempt > 1 ? `-${attempt}` : ''}）`
    try {
      return await prisma.department.create({
        data: {
          name,
          externalProvider: PROVIDER,
          externalTenantId: identity.tenantId == null ? null : String(identity.tenantId),
          externalSubject: sub,
        },
      })
    } catch (error) {
      if (!isPrismaUniqueError(error)) throw error
      const fields = uniqueFields(error)
      if (fields.includes('externalprovider')) {
        const again = await prisma.department.findUnique({ where })
        if (again) return again
      }
      // Otherwise a department-name conflict: retry with a suffixed name.
    }
  }
  throw new Error('department_name_conflict')
}

async function findExternalUser(sub: string) {
  return prisma.user.findUnique({
    where: { externalProvider_externalSubject: { externalProvider: PROVIDER, externalSubject: sub } },
    include: { department: true },
  })
}

async function syncExternalUser(
  user: { id: string; name: string; role: Role; departmentId: string | null },
  identity: SaasIdentity,
  sub: string,
) {
  const role = identity.role as Role
  let departmentId = user.departmentId
  if (role !== 'SYSTEM_ADMIN') {
    const dept = await ensureDepartment(identity, sub)
    departmentId = dept?.id ?? departmentId
  }
  if (identity.name && identity.name !== user.name) {
    await prisma.user.update({ where: { id: user.id }, data: { name: identity.name } })
  }
  if (role !== user.role || departmentId !== user.departmentId) {
    await prisma.user.update({ where: { id: user.id }, data: { role, departmentId } })
  }
}

async function provisionExternalUser(identity: SaasIdentity, sub: string) {
  const existing = await findExternalUser(sub)
  if (existing) {
    await syncExternalUser(existing, identity, sub)
    return existing
  }

  const department = await ensureDepartment(identity, sub)
  const role = identity.role as Role
  const emails = emailCandidates(identity, sub)
  const passwordHash = await bcryptjs.hash(randomBytes(24).toString('hex'), 12)

  for (const email of emails) {
    try {
      return await prisma.$transaction(async (tx) => {
        return tx.user.create({
          data: {
            email,
            name: identity.name || sub,
            passwordHash,
            role,
            departmentId: role === 'SYSTEM_ADMIN' ? null : department?.id ?? null,
            externalProvider: PROVIDER,
            externalSubject: sub,
          },
          include: { department: true },
        })
      })
    } catch (error) {
      if (!isPrismaUniqueError(error)) throw error
      const fields = uniqueFields(error)
      if (fields.includes('externalprovider')) {
        const again = await findExternalUser(sub)
        if (again) {
          await syncExternalUser(again, identity, sub)
          return again
        }
        throw error
      }
      if (fields.includes('email')) continue // try the placeholder address
      throw error
    }
  }
  throw new Error('provision_failed')
}

function failure(req: NextRequest, isJson: boolean, code: string, status = 401) {
  if (isJson) {
    return NextResponse.json({ error: 'SSO login failed', code }, { status })
  }
  // Relative Location: resolve against the browser-facing origin (behind Apache),
  // never against the container-internal host.
  return new NextResponse(null, {
    status: 303,
    headers: {
      Location: '/login?sso_error=1',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
    },
  })
}

export async function POST(req: NextRequest) {
  const isJson = (req.headers.get('content-type') || '').includes('application/json')

  let ticket = ''
  let state = ''
  try {
    if (isJson) {
      const body = (await req.json()) as { ticket?: string; state?: string }
      ticket = String(body.ticket || '')
      state = String(body.state || '')
    } else {
      const form = await req.formData()
      ticket = String(form.get('ticket') || '')
      state = String(form.get('state') || '')
    }
  } catch {
    return failure(req, isJson, 'BAD_REQUEST', 400)
  }

  if (!STATE_RE.test(state)) return failure(req, isJson, 'BAD_STATE', 400)

  const cookieState = req.cookies.get('sso_state')?.value || ''
  if (!cookieState || cookieState !== state) return failure(req, isJson, 'STATE_MISMATCH')

  const verified = verifySsoTicket(ticket)
  if (!verified.ok || !verified.payload) return failure(req, isJson, `TICKET_${verified.reason || 'INVALID'}`)
  const payload = verified.payload

  if (payload.state !== state) return failure(req, isJson, 'STATE_MISMATCH')

  // Single-use enforcement: keep the replay record for the full ticket validity window.
  try {
    const stored = await redis.set(`claw:sso:jti:${payload.jti}`, '1', 'EX', JTI_TTL_SEC, 'NX')
    if (stored !== 'OK') return failure(req, isJson, 'TICKET_REPLAYED')
  } catch {
    return failure(req, isJson, 'REPLAY_STORE_UNAVAILABLE', 503)
  }

  let identity: SaasIdentity
  try {
    identity = await fetchIdentity(payload.sub)
  } catch {
    return failure(req, isJson, 'IDENTITY_UNAVAILABLE', 503)
  }

  if (!identity.active) return failure(req, isJson, identity.reason || 'INACTIVE', 403)
  if (identity.sub !== payload.sub) return failure(req, isJson, 'SUBJECT_MISMATCH')
  if (!identity.role || !ALLOWED_ROLES.has(identity.role)) return failure(req, isJson, 'ROLE_NOT_ALLOWED', 403)

  let user
  try {
    user = await provisionExternalUser(identity, payload.sub)
  } catch (error) {
    console.error('[claw-sso] provision failed:', (error as Error)?.message || error)
    return failure(req, isJson, 'PROVISION_FAILED', 500)
  }

  const accessToken = await signAccessToken({ userId: user.id, role: user.role })
  const refreshToken = await signRefreshToken(user.id)
  const tokenHash = createHash('sha256').update(refreshToken).digest('hex')
  const refreshTokenData = {
    userId: user.id,
    tokenHash,
    expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
  }
  await prisma.refreshToken.deleteMany({ where: { userId: user.id } })
  try {
    await prisma.refreshToken.create({ data: refreshTokenData })
  } catch (error) {
    if (!isPrismaUniqueError(error)) throw error
    await prisma.refreshToken.deleteMany({ where: { userId: user.id } })
    await prisma.refreshToken.create({ data: refreshTokenData })
  }

  await prisma.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } })

  auditLog({
    userId: user.id,
    action: 'SSO_LOGIN',
    resource: 'auth',
    ipAddress: getClientIp(req),
    userAgent: req.headers.get('user-agent') || undefined,
    result: 'SUCCESS',
    details: { type: payload.type, role: identity.role },
  })

  const response = isJson
    ? NextResponse.json({
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          departmentId: user.departmentId,
        },
      })
    : new NextResponse(null, { status: 303, headers: { Location: '/' } })

  const secure = isSecure(req)
  response.cookies.set('access_token', accessToken, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    maxAge: 10800,
    path: '/',
  })
  response.cookies.set('refresh_token', refreshToken, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    maxAge: 604800,
    path: '/api/v1/auth',
  })
  // Login transaction is complete: destroy the state cookie.
  response.cookies.set('sso_state', '', {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    maxAge: 0,
    path: '/',
  })
  response.headers.set('Referrer-Policy', 'no-referrer')
  response.headers.set('Cache-Control', 'no-store')
  return response
}

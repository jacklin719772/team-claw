import { NextRequest, NextResponse } from 'next/server'
import { timingSafeEqual } from 'crypto'
import { auditLog } from '@/lib/audit'
import { provisionExternalUser, type SaasIdentity } from '@/lib/auth/external-provisioning'
import { ensureUserInstance } from '@/lib/bridge/instance-provisioner'

const SUB_RE = /^(sip:\d+:\d+|admin:\d+)$/
const ALLOWED_ROLES = new Set(['SYSTEM_ADMIN', 'DEPT_ADMIN', 'USER'])

function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(String(left || ''))
  const b = Buffer.from(String(right || ''))
  if (!a.length || a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

function getClientIp(req: NextRequest): string {
  return (
    req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    req.headers.get('x-real-ip') ||
    '127.0.0.1'
  )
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

// POST /api/internal/bridge/instance — ensure the caller's dedicated agent
// instance exists, is started, and is granted to their department.
export async function POST(req: NextRequest) {
  if (!safeEqual(req.headers.get('x-bridge-token') || '', process.env.CLAW_BRIDGE_TOKEN || '')) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }

  let body: unknown
  try {
    body = await req.json()
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body', code: 'BAD_REQUEST' }, { status: 400 })
  }

  const subject = String((body as { subject?: string })?.subject || '').trim()
  if (!SUB_RE.test(subject)) {
    return NextResponse.json({ error: 'Invalid subject', code: 'BAD_SUBJECT' }, { status: 400 })
  }

  let identity: SaasIdentity
  try {
    identity = await fetchIdentity(subject)
  } catch {
    return NextResponse.json({ error: 'Identity source unavailable', code: 'IDENTITY_UNAVAILABLE' }, { status: 503 })
  }
  if (!identity.active) {
    return NextResponse.json({ error: 'Account inactive', code: identity.reason || 'INACTIVE' }, { status: 403 })
  }
  if (identity.sub !== subject || !identity.role || !ALLOWED_ROLES.has(identity.role)) {
    return NextResponse.json({ error: 'Role not allowed', code: 'ROLE_NOT_ALLOWED' }, { status: 403 })
  }
  if (identity.role === 'SYSTEM_ADMIN') {
    return NextResponse.json({ error: 'Per-user instances are for tenant members', code: 'NOT_APPLICABLE' }, { status: 403 })
  }

  let user
  try {
    user = await provisionExternalUser(identity, subject)
  } catch {
    return NextResponse.json({ error: 'Provisioning failed', code: 'PROVISION_FAILED' }, { status: 500 })
  }
  if (!user.departmentId) {
    return NextResponse.json({ error: 'No department', code: 'NO_DEPARTMENT' }, { status: 403 })
  }

  try {
    const result = await ensureUserInstance(subject, user.departmentId)
    auditLog({
      userId: user.id,
      action: 'BRIDGE_INSTANCE_ENSURE',
      resource: 'instance',
      resourceId: result.instanceId,
      ipAddress: getClientIp(req),
      userAgent: req.headers.get('user-agent') || undefined,
      result: 'SUCCESS',
      details: { subject, state: result.state },
    })
    return NextResponse.json(result)
  } catch (error) {
    const message = (error as Error)?.message || 'instance_error'
    auditLog({
      userId: user.id,
      action: 'BRIDGE_INSTANCE_ENSURE',
      resource: 'instance',
      ipAddress: getClientIp(req),
      result: 'FAILURE',
      details: { subject, error: message },
    })
    return NextResponse.json({ error: 'Instance provisioning failed', code: message }, { status: 502 })
  }
}

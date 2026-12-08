import { createHash } from 'crypto'
import { prisma } from '@/lib/db'
import { redis } from '@/lib/redis'
import { signAccessToken } from '@/lib/auth/jwt'

const PROVIDER = 'qrtalkie'
const MEMORY_LIMIT = 2 * 1024 * 1024 * 1024
const READY_TIMEOUT_MS = 240_000
const LOCK_TTL_SEC = 600

function baseUrl(): string {
  return process.env.CLAW_INTERNAL_BASE_URL || 'http://127.0.0.1:3100'
}

export function instanceNameFor(subject: string): string {
  return 'agent-' + createHash('sha256').update(subject).digest('hex').slice(0, 12)
}

export interface EnsureResult {
  instanceId: string
  agentId: string
  state: 'created' | 'started' | 'reused'
  timings: Record<string, number | string>
}

async function getAdminToken(): Promise<string> {
  const admin =
    (await prisma.user.findFirst({
      where: { role: 'SYSTEM_ADMIN', status: 'ACTIVE', externalSubject: null },
      select: { id: true, role: true },
    })) ||
    (await prisma.user.findFirst({
      where: { role: 'SYSTEM_ADMIN', status: 'ACTIVE' },
      select: { id: true, role: true },
    }))
  if (!admin) throw new Error('no_admin_user')
  return signAccessToken({ userId: admin.id, role: admin.role }, { expiresIn: '120s' })
}

async function nativeCall(path: string, method: string, body: unknown, token: string) {
  const response = await fetch(baseUrl() + path, {
    method,
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),
    cache: 'no-store',
  })
  let json: unknown = null
  try {
    json = await response.json()
  } catch {
    json = null
  }
  return { status: response.status, json: json as { instance?: { id: string } } | null }
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function ensureAccess(instanceId: string, departmentId: string) {
  const existing = await prisma.instanceAccess.findUnique({
    where: { departmentId_instanceId: { departmentId, instanceId } },
    select: { id: true },
  })
  if (existing) return
  const token = await getAdminToken()
  const result = await nativeCall(
    '/api/v1/instance-access',
    'POST',
    { departmentId, instanceId, agentIds: null },
    token,
  )
  if (result.status !== 200 && result.status !== 201) {
    throw new Error('access_grant_failed:' + result.status)
  }
}

async function statusOf(instanceId: string) {
  const row = await prisma.instance.findUnique({ where: { id: instanceId }, select: { status: true } })
  return row?.status ?? null
}

async function waitReady(instanceId: string, justCreated: boolean) {
  const deadline = Date.now() + READY_TIMEOUT_MS
  let startAttempts = 0
  let firstStartAt = justCreated ? Date.now() + 90_000 : 0
  while (Date.now() < deadline) {
    const status = await statusOf(instanceId)
    if (status === 'ONLINE' || status === 'DEGRADED') return status
    if (status === 'INITIALIZING' && firstStartAt === 0) firstStartAt = Date.now() + 90_000
    if (Date.now() >= firstStartAt && startAttempts < 2) {
      startAttempts += 1
      const token = await getAdminToken()
      await nativeCall(`/api/v1/instances/${instanceId}/start`, 'POST', undefined, token).catch(() => null)
    }
    await sleep(3000)
  }
  throw new Error('instance_not_ready')
}

async function findBySubjectOrName(subject: string) {
  return (
    (await prisma.instance.findFirst({
      where: { ownerExternalProvider: PROVIDER, ownerExternalSubject: subject },
    })) || (await prisma.instance.findUnique({ where: { name: instanceNameFor(subject) } }))
  )
}

async function bindOwner(instanceId: string, subject: string): Promise<string> {
  try {
    await prisma.instance.update({
      where: { id: instanceId },
      data: { ownerExternalProvider: PROVIDER, ownerExternalSubject: subject },
    })
    return instanceId
  } catch (error) {
    if ((error as { code?: string }).code !== 'P2002') throw error
    const bound = await prisma.instance.findFirst({
      where: { ownerExternalProvider: PROVIDER, ownerExternalSubject: subject },
    })
    if (bound) return bound.id
    throw error
  }
}

async function waitForExisting(subject: string, timeoutMs: number) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const found = await findBySubjectOrName(subject)
    if (found) return found
    await sleep(2000)
  }
  return null
}

export async function ensureUserInstance(subject: string, departmentId: string): Promise<EnsureResult> {
  const t0 = Date.now()
  const timings: Record<string, number | string> = {}
  let instance = await findBySubjectOrName(subject)
  let createdHere = false

  if (!instance) {
    const lockKey = 'claw:provision:' + subject
    const acquired = await redis.set(lockKey, '1', 'EX', LOCK_TTL_SEC, 'NX')
    if (acquired !== 'OK') {
      const found = await waitForExisting(subject, 120_000)
      if (!found) throw new Error('provision_busy')
      instance = found
    } else {
      try {
        instance = await findBySubjectOrName(subject)
        if (!instance) {
          const token = await getAdminToken()
          const name = instanceNameFor(subject)
          const created = await nativeCall(
            '/api/v1/instances',
            'POST',
            {
              name,
              description: 'Auto-provisioned per-user agent',
              defaultAgentId: 'main',
              docker: { restartPolicy: 'unless-stopped', memoryLimit: MEMORY_LIMIT },
            },
            token,
          )
          timings.createCallMs = Date.now() - t0
          if (created.status === 201 && created.json?.instance?.id) {
            instance = await prisma.instance.findUnique({ where: { id: created.json.instance.id } })
          } else if (created.status === 409) {
            instance = await prisma.instance.findUnique({ where: { name } })
          }
          if (!instance) throw new Error('instance_create_failed:' + created.status)
          createdHere = true
          timings.createdAtMs = Date.now() - t0
        }
      } finally {
        await redis.del(lockKey).catch(() => null)
      }
    }
  }

  const id = await bindOwner(instance.id, subject)
  await ensureAccess(id, departmentId)
  const previousStatus = instance.status
  await waitReady(id, createdHere)
  timings.totalMs = Date.now() - t0

  let state: EnsureResult['state'] = 'reused'
  if (createdHere) state = 'created'
  else if (previousStatus !== 'ONLINE' && previousStatus !== 'DEGRADED' && previousStatus !== 'INITIALIZING') {
    state = 'started'
  }

  return { instanceId: id, agentId: 'main', state, timings }
}

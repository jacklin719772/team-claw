import { prisma } from '@/lib/db'
import { redis } from '@/lib/redis'

const CACHE_TTL_SEC = 60
const FETCH_TIMEOUT_MS = 3000

export type ExternalAuthResult =
  | { ok: true; role?: string }
  | { ok: false; reason: string }

interface SaasIdentityResponse {
  active?: boolean
  role?: string
  reason?: string
}

/**
 * Revalidate an externally provisioned user against the SaaS identity source.
 * Results are cached for at most 60 seconds; on cache miss with SaaS
 * unavailable the request is denied (per Step 03.2 requirements).
 */
export async function revalidateExternalUser(
  user: { id: string; externalSubject: string | null },
  options: { force?: boolean } = {},
): Promise<ExternalAuthResult> {
  if (!user.externalSubject) return { ok: true }

  const cacheKey = `claw:identity:${user.id}`

  if (!options.force) {
    try {
      const cached = await redis.get(cacheKey)
      if (cached) {
        const parsed = JSON.parse(cached) as SaasIdentityResponse
        if (parsed.active) return { ok: true, role: parsed.role }
        return { ok: false, reason: parsed.reason || 'inactive' }
      }
    } catch {
      // fall through to live check
    }
  }

  const base = process.env.SAAS_INTERNAL_URL
  if (!base) return { ok: false, reason: 'not_configured' }

  try {
    const url = `${base.replace(/\/+$/, '')}/api/internal/claw-identity?sub=${encodeURIComponent(user.externalSubject)}`
    const response = await fetch(url, {
      headers: { 'x-internal-token': process.env.CLAW_INTERNAL_TOKEN || '' },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      cache: 'no-store',
    })
    if (!response.ok) return { ok: false, reason: 'unavailable' }

    const data = (await response.json()) as SaasIdentityResponse
    try {
      await redis.set(
        cacheKey,
        JSON.stringify({ active: Boolean(data.active), role: data.role, reason: data.reason }),
        'EX',
        CACHE_TTL_SEC,
      )
    } catch {
      // cache write failure is non-fatal
    }
    if (data.active) return { ok: true, role: data.role }
    return { ok: false, reason: data.reason || 'inactive' }
  } catch {
    return { ok: false, reason: 'unavailable' }
  }
}

export async function revokeUserSessions(userId: string): Promise<void> {
  await prisma.refreshToken.deleteMany({ where: { userId } })
}

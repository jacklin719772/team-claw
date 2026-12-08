import { prisma } from '@/lib/db'
import { Role } from '@/generated/prisma'
import bcryptjs from 'bcryptjs'
import { randomBytes } from 'crypto'

export const PROVIDER = 'qrtalkie'

export interface SaasIdentity {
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

export function isPrismaUniqueError(error: unknown): error is { code: string; meta?: { target?: string[] | string }; message?: string } {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { code?: string }).code === 'P2002'
  )
}

export function uniqueTarget(error: { meta?: { target?: string[] | string } }): string {
  const target = error.meta?.target
  return Array.isArray(target) ? target.join(',') : String(target || '')
}

export function uniqueFields(error: { meta?: { target?: string[] | string }; message?: string }): string {
  return (uniqueTarget(error) + ' ' + String(error.message || '')).toLowerCase()
}

export function emailCandidates(identity: SaasIdentity, sub: string): string[] {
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

export async function ensureDepartment(identity: SaasIdentity, sub: string) {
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

export async function findExternalUser(sub: string) {
  return prisma.user.findUnique({
    where: { externalProvider_externalSubject: { externalProvider: PROVIDER, externalSubject: sub } },
    include: { department: true },
  })
}

export async function syncExternalUser(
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

export async function provisionExternalUser(identity: SaasIdentity, sub: string) {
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

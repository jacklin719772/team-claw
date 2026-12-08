import { NextRequest, NextResponse } from 'next/server'
import { randomBytes } from 'crypto'

export const dynamic = 'force-dynamic'

export async function GET(req: NextRequest) {
  const src = req.nextUrl.searchParams.get('src') || 'console'
  if (src !== 'console' && src !== 'chat') {
    return NextResponse.json({ error: 'invalid src' }, { status: 400 })
  }

  const state = randomBytes(32).toString('base64url')
  const saasUrl = (process.env.CLAW_SSO_SAAS_URL || 'https://cloud.qrtalkie.cn').replace(/\/+$/, '')
  const chatUrl = (process.env.CLAW_SSO_CHAT_URL || 'https://chat.qrtalkie.cn').replace(/\/+$/, '')
  const target =
    src === 'console'
      ? `${saasUrl}/api/sso/claw-bridge?state=${encodeURIComponent(state)}`
      : `${chatUrl}/api/chat/sso-launch?state=${encodeURIComponent(state)}`

  const response = NextResponse.redirect(target)
  const secure = req.headers.get('x-forwarded-proto') === 'https'
  response.cookies.set('sso_state', state, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    maxAge: 300,
    path: '/',
  })
  response.headers.set('Referrer-Policy', 'no-referrer')
  response.headers.set('Cache-Control', 'no-store')
  return response
}

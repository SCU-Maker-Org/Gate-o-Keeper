import { computed, reactive } from 'vue'
import { api, ApiClientError, bindTokenProvider } from '../lib/api'
import { beginAuthentikLogin, getOrCreateDeviceId, inferDeviceName } from '../lib/pkce'
import type { AuthTokenResponse, MeResponse } from '../types/api'

const SESSION_STORAGE_KEY = 'locker_session_v1'
const JWT_EXPIRY_LEEWAY_SEC = 5

interface SessionState {
  accessToken: string | null
  deviceSessionId: string | null
  me: MeResponse | null
  initialized: boolean
  notice: string | null
}

interface StoredSession {
  accessToken: string
  deviceSessionId: string | null
}

const state = reactive<SessionState>({
  accessToken: null,
  deviceSessionId: null,
  me: null,
  initialized: false,
  notice: null,
})

let refreshInFlight: Promise<string | null> | null = null
let sessionExpiredHandler: (() => void) | null = null

export function setSessionExpiredHandler(handler: () => void) {
  sessionExpiredHandler = handler
}

function isJwtUnexpired(token: string): boolean {
  const parts = token.split('.')
  if (parts.length !== 3 || !parts[1]) {
    return false
  }
  try {
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/')
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=')
    const payload = JSON.parse(atob(padded)) as { exp?: unknown }
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
      return false
    }
    return payload.exp > Math.floor(Date.now() / 1000) + JWT_EXPIRY_LEEWAY_SEC
  } catch {
    return false
  }
}

function parseStoredSession(raw: string | null): StoredSession | null {
  if (!raw) {
    return null
  }
  try {
    const parsed = JSON.parse(raw) as { accessToken?: unknown; deviceSessionId?: unknown }
    if (typeof parsed.accessToken !== 'string' || !parsed.accessToken) {
      return null
    }
    if (!isJwtUnexpired(parsed.accessToken)) {
      return null
    }
    return {
      accessToken: parsed.accessToken,
      deviceSessionId: typeof parsed.deviceSessionId === 'string' ? parsed.deviceSessionId : null,
    }
  } catch {
    return null
  }
}

function readStoredSession(): StoredSession | null {
  try {
    const raw = localStorage.getItem(SESSION_STORAGE_KEY)
    const parsed = parseStoredSession(raw)
    if (raw && !parsed) {
      localStorage.removeItem(SESSION_STORAGE_KEY)
    }
    return parsed
  } catch {
    return null
  }
}

function writeStoredSession(accessToken: string, deviceSessionId: string | null) {
  try {
    localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify({ accessToken, deviceSessionId }))
  } catch {
    // Ignore storage quota or restricted context errors; memory state remains active.
  }
}

function clearStoredSession() {
  try {
    localStorage.removeItem(SESSION_STORAGE_KEY)
  } catch {
    // Ignore storage access errors.
  }
}

function applyTokenResponse(res: AuthTokenResponse) {
  state.accessToken = res.accessToken
  state.deviceSessionId = res.deviceSessionId
  writeStoredSession(res.accessToken, res.deviceSessionId)
}

function resetMemorySession() {
  state.accessToken = null
  state.deviceSessionId = null
  state.me = null
}

if (typeof window !== 'undefined') {
  window.addEventListener('storage', (event) => {
    if (event.key !== SESSION_STORAGE_KEY) {
      return
    }
    const parsed = parseStoredSession(event.newValue)
    if (!parsed) {
      resetMemorySession()
      sessionExpiredHandler?.()
      return
    }
    state.accessToken = parsed.accessToken
    state.deviceSessionId = parsed.deviceSessionId
  })
}

async function doRefreshAccessToken(): Promise<string | null> {
  if (refreshInFlight) {
    return refreshInFlight
  }

  refreshInFlight = (async () => {
    try {
      // Serialize across tabs: the refresh cookie is shared and rotated on every call, so
      // concurrent refreshes from several tabs would trip reuse detection and log the user out.
      // The cookie is re-read when the lock is acquired, so later tabs use the rotated one.
      const res = navigator.locks
        ? await navigator.locks.request('locker-refresh-session', () => api.refresh())
        : await api.refresh()
      applyTokenResponse(res)
      return res.accessToken
    } catch {
      resetMemorySession()
      clearStoredSession()
      return null
    } finally {
      refreshInFlight = null
    }
  })()

  return refreshInFlight
}

bindTokenProvider({
  getAccessToken: () => state.accessToken,
  refreshAccessToken: doRefreshAccessToken,
  clearSession: (reason?: string) => {
    resetMemorySession()
    clearStoredSession()
    if (reason && !state.notice) {
      state.notice = reason
    }
    sessionExpiredHandler?.()
  },
})

export function useSession() {
  const isAuthenticated = computed(() => Boolean(state.accessToken && state.me))
  const isAdmin = computed(() => state.me?.role === 'admin')

  async function restoreSession(): Promise<boolean> {
    if (state.initialized && state.me && state.accessToken) {
      return true
    }

    const stored = readStoredSession()
    if (stored) {
      state.accessToken = stored.accessToken
      state.deviceSessionId = stored.deviceSessionId
      try {
        // Always re-fetch /api/me so the backend validates signature, Redis revocation, and role.
        state.me = await api.me()
        state.initialized = true
        return true
      } catch (err) {
        if (
          err instanceof ApiClientError &&
          (err.status === 401 || err.status === 403 || err.code === 'DEVICE_KICKED')
        ) {
          clearStoredSession()
        }
        resetMemorySession()
        state.initialized = true
        return false
      }
    }

    const token = await doRefreshAccessToken()
    if (!token) {
      state.initialized = true
      return false
    }
    try {
      state.me = await api.me()
      state.initialized = true
      return true
    } catch {
      resetMemorySession()
      clearStoredSession()
      state.initialized = true
      return false
    }
  }

  async function startLogin() {
    state.notice = null
    const url = await beginAuthentikLogin()
    window.location.assign(url)
  }

  async function completeCallback(code: string, verifier: string, redirectUri: string) {
    const tokenRes = await api.ssoExchange({
      code,
      codeVerifier: verifier,
      redirectUri,
      deviceId: getOrCreateDeviceId(),
      deviceName: inferDeviceName(),
    })
    applyTokenResponse(tokenRes)
    state.me = await api.me()
    state.initialized = true
    state.notice = null
  }

  async function reloadMe() {
    state.me = await api.me()
  }

  async function signOut() {
    try {
      if (state.accessToken) {
        await api.logout()
      }
    } finally {
      resetMemorySession()
      clearStoredSession()
    }
  }

  function clearNotice() {
    state.notice = null
  }

  return {
    state,
    isAuthenticated,
    isAdmin,
    restoreSession,
    startLogin,
    completeCallback,
    reloadMe,
    signOut,
    clearNotice,
  }
}

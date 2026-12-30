import type { AuthBundle } from '@/stores/auth-store'

const reminderPrefix = 'new-api:email-binding-reminder:'
const pendingValue = 'pending'
const dismissedValue = 'dismissed'

function reminderKey(sessionID: string): string {
  return `${reminderPrefix}${sessionID}`
}

export function markEmailBindingReminder(bundle: AuthBundle): void {
  if (typeof window === 'undefined') return
  const key = reminderKey(bundle.session.sid)
  if (bundle.user.email) {
    window.sessionStorage.removeItem(key)
    return
  }
  window.sessionStorage.setItem(key, pendingValue)
}

export function getEmailBindingReminderState(
  sessionID: string,
  hasEmail: boolean
): 'pending' | 'dismissed' | null {
  if (typeof window === 'undefined' || !sessionID) return null
  const key = reminderKey(sessionID)
  if (hasEmail) {
    window.sessionStorage.removeItem(key)
    return null
  }
  const value = window.sessionStorage.getItem(key)
  return value === pendingValue || value === dismissedValue ? value : null
}

export function dismissEmailBindingReminder(sessionID: string): void {
  if (typeof window === 'undefined' || !sessionID) return
  window.sessionStorage.setItem(reminderKey(sessionID), dismissedValue)
}

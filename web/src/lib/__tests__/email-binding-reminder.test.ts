import { afterEach, expect, it } from 'vitest'

import {
  dismissEmailBindingReminder,
  getEmailBindingReminderState,
  markEmailBindingReminder,
} from '../email-binding-reminder'
import type { AuthBundle } from '@/stores/auth-store'

const bundle: AuthBundle = {
  access_token: 'token',
  token_type: 'Bearer',
  access_expires_at: 1,
  user: { id: 1, username: 'user', role: 1 },
  session: {
    sid: 'session-1',
    current: true,
    login_method: 'password',
    ip: '',
    user_agent: '',
    created_at: 1,
    last_active_at: 1,
    expires_at: 2,
  },
}

afterEach(() => {
  window.sessionStorage.clear()
})

it('marks an email-less login session as pending once', () => {
  markEmailBindingReminder(bundle)

  expect(getEmailBindingReminderState('session-1', false)).toBe('pending')
  dismissEmailBindingReminder('session-1')
  expect(getEmailBindingReminderState('session-1', false)).toBe('dismissed')
})

it('does not keep a reminder for a user who already has an email', () => {
  markEmailBindingReminder({
    ...bundle,
    user: { ...bundle.user, email: 'user@example.com' },
  })

  expect(getEmailBindingReminderState('session-1', false)).toBeNull()
})

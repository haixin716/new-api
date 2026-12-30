import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from '@tanstack/react-router'

import { Button } from '@/components/ui/button'
import { Dialog } from '@/components/dialog'
import {
  dismissEmailBindingReminder,
  getEmailBindingReminderState,
} from '@/lib/email-binding-reminder'
import { useAuthStore } from '@/stores/auth-store'

export function EmailBindingReminder() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const user = useAuthStore((state) => state.auth.user)
  const session = useAuthStore((state) => state.auth.session)
  const [dismissedSessionID, setDismissedSessionID] = useState<string>()
  const open = Boolean(
    session &&
      user &&
      !user.email &&
      session.sid !== dismissedSessionID &&
      getEmailBindingReminderState(session.sid, false) === 'pending'
  )

  const close = () => {
    if (!session) return
    dismissEmailBindingReminder(session.sid)
    setDismissedSessionID(session.sid)
  }

  const goToSecurity = async () => {
    close()
    await navigate({ to: '/security' })
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) close()
      }}
      title={t('Bind Email')}
      contentClassName='sm:max-w-md'
      footer={
        <>
          <Button type='button' variant='outline' onClick={close}>
            {t('Later')}
          </Button>
          <Button type='button' onClick={() => void goToSecurity()}>
            {t('Bind Email')}
          </Button>
        </>
      }
    >
      <p className='text-muted-foreground text-sm'>
        {t('Bind an email address to your account.')}
      </p>
    </Dialog>
  )
}

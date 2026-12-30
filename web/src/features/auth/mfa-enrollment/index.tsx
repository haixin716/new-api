/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { AuthLayout } from '../auth-layout'
import { enableLoginMFA, setupLoginMFA } from '../api'
import { useAuthRedirect } from '../hooks/use-auth-redirect'
import { TwoFASetupDialog } from '@/features/security/components/dialogs/two-fa-setup-dialog'
import type { TwoFASetupData } from '../types'
import { AuthOperationError } from '@/lib/secure-verification'
import { handleServerError } from '@/lib/handle-server-error'
import { useAuthStore } from '@/stores/auth-store'

export function MFAEnrollment() {
  const { t } = useTranslation()
  const [pending] = useState(
    () => useAuthStore.getState().auth.pendingLoginVerification
  )
  const controllerRef = useRef<AbortController | null>(null)
  const [setupData, setSetupData] = useState<TwoFASetupData | null>(null)
  const [loading, setLoading] = useState(true)
  const [enabling, setEnabling] = useState(false)
  const [error, setError] = useState<string>()
  const { handleLoginSuccess, redirectToLogin } = useAuthRedirect()

  useEffect(() => {
    if (!pending?.challenge.require_mfa_enrollment) {
      redirectToLogin()
      return
    }
    const controller = new AbortController()
    controllerRef.current = controller
    useAuthStore.getState().auth.setPendingLoginVerification(null)
    void (async () => {
      try {
        setSetupData(
          await setupLoginMFA(pending.challenge.flow_token, controller.signal)
        )
      } catch (cause) {
        if (controller.signal.aborted) return
        handleServerError(AuthOperationError.from(cause))
        redirectToLogin()
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    })()
    return () => controller.abort()
  }, [pending, redirectToLogin])

  const handleEnable = async (code: string) => {
    if (!pending || !setupData || enabling) return
    setEnabling(true)
    setError(undefined)
    try {
      const bundle = await enableLoginMFA(
        code,
        pending.challenge.flow_token,
        controllerRef.current?.signal ?? new AbortController().signal
      )
      await handleLoginSuccess(bundle, pending.redirectTo)
      toast.success(t('Signed in'))
    } catch (cause) {
      if (controllerRef.current?.signal.aborted) return
      const failure = AuthOperationError.from(cause)
      if (failure.code === 'TWOFA_CODE_INVALID') {
        setError(failure.message)
      } else {
        handleServerError(failure)
        redirectToLogin()
      }
    } finally {
      setEnabling(false)
    }
  }

  return (
    <AuthLayout>
      <TwoFASetupDialog
        open={Boolean(pending?.challenge.require_mfa_enrollment)}
        setupData={setupData}
        loading={enabling}
        initializing={loading}
        error={error}
        onCancel={redirectToLogin}
        onEnable={handleEnable}
      />
    </AuthLayout>
  )
}

package model

import (
	"crypto/hmac"
	"errors"
	"time"

	"github.com/QuantumNous/new-api/common"
	"gorm.io/gorm"
)

var ErrTwoFASetupInvalid = errors.New("The two-factor setup has expired or changed. Start setup again.")
var ErrTwoFACodeInvalid = errors.New("The authenticator code is incorrect.")

// LoginMFAEnrollmentPayload binds a first-factor login to the pending TOTP
// enrollment. The secret itself remains in the pending TwoFA row and is never
// copied into the flow payload.
type LoginMFAEnrollmentPayload struct {
	AuthVersion           int64  `json:"auth_version"`
	LoginMethod           string `json:"login_method"`
	PendingGitHubID       string `json:"pending_github_id,omitempty"`
	PendingGitHubLegacyID string `json:"pending_github_legacy_id,omitempty"`
	TwoFAID               int    `json:"twofa_id,omitempty"`
	SecretHash            string `json:"secret_hash,omitempty"`
}

type LoginMFAEnrollmentResult struct {
	UserID                int
	AuthVersion           int64
	LoginMethod           string
	PendingGitHubID       string
	PendingGitHubLegacyID string
	GitHubBindingMigrated bool
}

func CreateLoginMFAEnrollmentFlow(userId int, payload LoginMFAEnrollmentPayload, expiresAt time.Time) (string, error) {
	if userId <= 0 || payload.AuthVersion <= 0 || payload.LoginMethod == "" {
		return "", ErrTwoFASetupInvalid
	}
	encoded, err := common.Marshal(payload)
	if err != nil {
		return "", err
	}
	token, _, err := CreateAuthFlow(AuthFlowCreate{
		Purpose: AuthFlowPurposeLoginMFAEnrollment,
		UserId:  userId,
		Payload: string(encoded), ExpiresAt: expiresAt,
	})
	return token, err
}

func GetLoginMFAEnrollment(token string) (*AuthFlow, *LoginMFAEnrollmentPayload, *User, error) {
	flow, err := GetAuthFlow(token, AuthFlowMatch{Purpose: AuthFlowPurposeLoginMFAEnrollment})
	if err != nil {
		return nil, nil, nil, err
	}
	var payload LoginMFAEnrollmentPayload
	if err := common.UnmarshalJsonStr(flow.Payload, &payload); err != nil || payload.AuthVersion <= 0 || payload.LoginMethod == "" {
		return nil, nil, nil, ErrAuthFlowInvalid
	}
	user, err := GetUserById(flow.UserId, false)
	if err != nil {
		return nil, nil, nil, err
	}
	if user.Status != common.UserStatusEnabled || user.AuthVersion != payload.AuthVersion {
		return nil, nil, nil, ErrUserSessionInactive
	}
	if enabled, err := IsTwoFAEnabled(user.Id); err != nil {
		return nil, nil, nil, err
	} else if enabled {
		return nil, nil, nil, ErrTwoFAAlreadyEnabled
	}
	return flow, &payload, user, nil
}

// BeginLoginMFAEnrollment stores the pending TOTP credential and backup codes
// under the unconsumed login enrollment flow. The flow row is locked so two
// concurrent setup requests cannot replace each other unpredictably.
func BeginLoginMFAEnrollment(token, secret string, backupCodes []string) error {
	if token == "" || secret == "" || len(backupCodes) == 0 {
		return ErrTwoFASetupInvalid
	}
	return DB.Transaction(func(tx *gorm.DB) error {
		var flow AuthFlow
		if err := lockForUpdate(applyAuthFlowMatch(tx, token, AuthFlowMatch{Purpose: AuthFlowPurposeLoginMFAEnrollment})).First(&flow).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrAuthFlowInvalid
			}
			return err
		}
		if flow.ConsumedAt != nil {
			return ErrAuthFlowConsumed
		}
		if !flow.ExpiresAt.After(time.Now()) {
			return ErrAuthFlowExpired
		}

		var payload LoginMFAEnrollmentPayload
		if err := common.UnmarshalJsonStr(flow.Payload, &payload); err != nil || payload.AuthVersion <= 0 || payload.LoginMethod == "" {
			return ErrAuthFlowInvalid
		}
		var user User
		if err := lockForUpdate(tx).First(&user, flow.UserId).Error; err != nil {
			return err
		}
		if user.Status != common.UserStatusEnabled || user.AuthVersion != payload.AuthVersion {
			return ErrUserSessionInactive
		}

		var existing TwoFA
		err := lockForUpdate(tx).Where("user_id = ?", user.Id).First(&existing).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err == nil {
			if existing.IsEnabled {
				return ErrTwoFAAlreadyEnabled
			}
			if err := tx.Unscoped().Delete(&existing).Error; err != nil {
				return err
			}
		}

		pending := &TwoFA{UserId: user.Id, Secret: secret}
		if err := tx.Create(pending).Error; err != nil {
			return err
		}
		if err := replaceBackupCodesWithTx(tx, user.Id, backupCodes); err != nil {
			return err
		}
		payload.TwoFAID = pending.Id
		payload.SecretHash = common.GenerateHMACWithKey([]byte("twofa-enrollment:"+common.SessionSecret), secret)
		encoded, err := common.Marshal(payload)
		if err != nil {
			return err
		}
		return tx.Model(&AuthFlow{}).Where("id = ? AND consumed_at IS NULL", flow.Id).Update("payload", string(encoded)).Error
	})
}

func CompleteLoginMFAEnrollment(token, code string) (*LoginMFAEnrollmentResult, error) {
	cleanCode, err := common.ValidateNumericCode(code)
	if err != nil {
		return nil, ErrTwoFACodeInvalid
	}
	result := &LoginMFAEnrollmentResult{}
	err = DB.Transaction(func(tx *gorm.DB) error {
		now := time.Now()
		match := AuthFlowMatch{Purpose: AuthFlowPurposeLoginMFAEnrollment}
		updated := applyAuthFlowMatch(tx.Model(&AuthFlow{}), token, match).
			Where("consumed_at IS NULL AND expires_at > ?", now).
			Update("consumed_at", now)
		if updated.Error != nil {
			return updated.Error
		}
		var flow AuthFlow
		if err := applyAuthFlowMatch(tx, token, match).First(&flow).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrAuthFlowInvalid
			}
			return err
		}
		if updated.RowsAffected != 1 {
			return ErrAuthFlowConsumed
		}
		if !flow.ExpiresAt.After(time.Now()) {
			return ErrAuthFlowExpired
		}

		var payload LoginMFAEnrollmentPayload
		if err := common.UnmarshalJsonStr(flow.Payload, &payload); err != nil || payload.AuthVersion <= 0 || payload.LoginMethod == "" || payload.TwoFAID <= 0 || payload.SecretHash == "" {
			return ErrTwoFASetupInvalid
		}
		var user User
		if err := lockForUpdate(tx).First(&user, flow.UserId).Error; err != nil {
			return err
		}
		if user.Status != common.UserStatusEnabled || user.AuthVersion != payload.AuthVersion {
			return ErrUserSessionInactive
		}
		var pending TwoFA
		if err := lockForUpdate(tx).Where("id = ? AND user_id = ? AND is_enabled = ?", payload.TwoFAID, user.Id, false).First(&pending).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrTwoFASetupInvalid
			}
			return err
		}
		secretHash := common.GenerateHMACWithKey([]byte("twofa-enrollment:"+common.SessionSecret), pending.Secret)
		if !hmac.Equal([]byte(payload.SecretHash), []byte(secretHash)) {
			return ErrTwoFASetupInvalid
		}
		accepted, err := pending.consumeTOTP(tx, cleanCode)
		if err != nil {
			return err
		}
		if !accepted {
			return ErrTwoFACodeInvalid
		}
		nextVersion, err := IncrementUserAuthVersionWithTx(tx, user.Id)
		if err != nil {
			return err
		}
		migrated := false
		if payload.PendingGitHubID != "" && payload.PendingGitHubLegacyID != "" {
			migrated, err = MigrateLegacyGitHubBindingWithTx(tx, user.Id, payload.PendingGitHubLegacyID, payload.PendingGitHubID)
			if err != nil {
				return err
			}
		}
		result.UserID = user.Id
		result.AuthVersion = nextVersion
		result.LoginMethod = payload.LoginMethod
		result.PendingGitHubID = payload.PendingGitHubID
		result.PendingGitHubLegacyID = payload.PendingGitHubLegacyID
		result.GitHubBindingMigrated = migrated
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrAuthFlowInvalid) || errors.Is(err, ErrAuthFlowExpired) || errors.Is(err, ErrAuthFlowConsumed) {
			return nil, ErrTwoFASetupInvalid
		}
		return nil, err
	}
	if err := PublishUserAuthCache(result.UserID); err != nil {
		return nil, err
	}
	return result, nil
}

type twoFAEnrollmentPayload struct {
	TwoFAID       int                    `json:"twofa_id"`
	SecretHash    string                 `json:"secret_hash"`
	Authorization *AuthFlowAuthorization `json:"authorization"`
}

// CreateTwoFAEnrollment stores the pending credential, recovery codes and
// session-bound flow atomically. Reinitialization invalidates the previous setup.
func CreateTwoFAEnrollment(identity AuthSessionIdentity, authorization *AuthFlowAuthorization, secret string, backupCodes []string, expiresAt time.Time) (string, error) {
	if authorization == nil || authorization.ProofID <= 0 || authorization.AuthSessionIdentity != identity {
		return "", ErrTwoFASetupInvalid
	}
	var token string
	err := DB.Transaction(func(tx *gorm.DB) error {
		if err := ValidateAuthSessionWithTx(tx, identity); err != nil {
			return err
		}
		var existing TwoFA
		err := lockForUpdate(tx).Where("user_id = ?", identity.UserID).First(&existing).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err == nil {
			if existing.IsEnabled {
				return ErrTwoFAAlreadyEnabled
			}
			if err := tx.Unscoped().Delete(&existing).Error; err != nil {
				return err
			}
		}
		pending := &TwoFA{UserId: identity.UserID, Secret: secret}
		if err := tx.Create(pending).Error; err != nil {
			return err
		}
		if err := replaceBackupCodesWithTx(tx, identity.UserID, backupCodes); err != nil {
			return err
		}
		payload, err := common.Marshal(twoFAEnrollmentPayload{
			TwoFAID: pending.Id, SecretHash: common.GenerateHMACWithKey([]byte("twofa-enrollment:"+common.SessionSecret), secret),
			Authorization: authorization,
		})
		if err != nil {
			return err
		}
		token, _, err = createAuthFlowWithTx(tx, AuthFlowCreate{
			Purpose: AuthFlowPurposeTwoFASetup, UserId: identity.UserID, SessionId: identity.SessionID,
			Payload: string(payload), ExpiresAt: expiresAt,
		})
		return err
	})
	return token, err
}

// EnableTwoFAEnrollment validates and consumes one setup in the same transaction
// as factor activation and auth_version advancement. A bad code can be retried.
func EnableTwoFAEnrollment(identity AuthSessionIdentity, token, code string) error {
	cleanCode, err := common.ValidateNumericCode(code)
	if err != nil {
		return ErrTwoFACodeInvalid
	}
	_, err = ConsumeAuthFlowWithAction(token, AuthFlowMatch{
		Purpose: AuthFlowPurposeTwoFASetup, UserId: identity.UserID, SessionId: identity.SessionID,
	}, func(tx *gorm.DB, flow *AuthFlow) error {
		var payload twoFAEnrollmentPayload
		if err := common.UnmarshalJsonStr(flow.Payload, &payload); err != nil {
			return err
		}
		if payload.Authorization == nil || payload.Authorization.ProofID <= 0 || payload.Authorization.AuthSessionIdentity != identity {
			return ErrTwoFASetupInvalid
		}
		if err := ValidateAuthSessionWithTx(tx, identity); err != nil {
			return err
		}
		var pending TwoFA
		if err := lockForUpdate(tx).Where("id = ? AND user_id = ? AND is_enabled = ?", payload.TwoFAID, identity.UserID, false).First(&pending).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrTwoFASetupInvalid
			}
			return err
		}
		secretHash := common.GenerateHMACWithKey([]byte("twofa-enrollment:"+common.SessionSecret), pending.Secret)
		if !hmac.Equal([]byte(payload.SecretHash), []byte(secretHash)) {
			return ErrTwoFASetupInvalid
		}
		accepted, err := pending.consumeTOTP(tx, cleanCode)
		if err != nil {
			return err
		}
		if !accepted {
			return ErrTwoFACodeInvalid
		}
		_, err = IncrementUserAuthVersionWithTx(tx, identity.UserID)
		return err
	})
	if errors.Is(err, ErrAuthFlowInvalid) || errors.Is(err, ErrAuthFlowExpired) || errors.Is(err, ErrAuthFlowConsumed) {
		return ErrTwoFASetupInvalid
	}
	if err != nil {
		return err
	}
	return PublishUserAuthCache(identity.UserID)
}

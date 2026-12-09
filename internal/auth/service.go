package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"auth-service/internal/email"
	"auth-service/internal/model"
	"auth-service/internal/repository"
	"auth-service/internal/security"
)

var ErrInvalidCredential = errors.New("invalid credential")

const RefreshTokenExpiry = 30 * 24 * time.Hour

type TokenPair struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int64
	User         *model.User
}

type Service struct {
	jwt         *JWTService
	userRepo    *repository.UserRepository
	refreshRepo *repository.RefreshTokenRepository
	deviceRepo  *repository.DeviceRepository
	emailSvc    email.Service
}

func NewService(
	jwt *JWTService,
	userRepo *repository.UserRepository,
	refreshRepo *repository.RefreshTokenRepository,
	deviceRepo *repository.DeviceRepository,
	emailSvc email.Service,
) *Service {
	return &Service{
		jwt:         jwt,
		userRepo:    userRepo,
		refreshRepo: refreshRepo,
		deviceRepo:  deviceRepo,
		emailSvc:    emailSvc,
	}
}

func (s *Service) Login(
	ctx context.Context,
	email string,
	password string,
	deviceInfo model.DeviceInfo,
) (*TokenPair, error) {
	u, err := s.userRepo.FindByEmail(email)
	if err != nil {
		return nil, ErrInvalidCredential
	}

	if u.PasswordHash == nil {
		return nil, ErrInvalidCredential
	}

	valid, err := security.VerifyPassword(password, *u.PasswordHash)
	if err != nil || !valid {
		return nil, ErrInvalidCredential
	}

	device := &model.Device{
		UserID:     u.ID,
		DeviceID:   deviceInfo.DeviceID,
		DeviceName: deviceInfo.DeviceName,
		Browser:    deviceInfo.Browser,
		OS:         deviceInfo.OS,
		LastIP:     deviceInfo.IP,
	}

	isNewDevice, err := s.deviceRepo.Upsert(ctx, device)
	if err != nil {
		return nil, fmt.Errorf("record login device: %w", err)
	}

	if isNewDevice {
		if u.Email != nil {
			err := s.emailSvc.SendNewDeviceLoginEmail(
				*u.Email,
				deviceInfo.DeviceName,
				deviceInfo.Browser,
				deviceInfo.OS,
				deviceInfo.IP,
				time.Now(),
			)

			if err != nil {
				// Jangan gagalkan login hanya karena email notifikasi gagal.
				fmt.Printf("Failed to send new device notification: %v\n", err)
			}
		}
	}

	accessToken, err := s.jwt.GenerateToken(
		fmt.Sprint(u.ID),
		[]string{},
	)
	if err != nil {
		return nil, err
	}

	refreshToken, err := GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	err = s.refreshRepo.Create(
		ctx,
		u.ID,
		HashRefreshToken(refreshToken),
		time.Now().Add(RefreshTokenExpiry),
	)
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresIn:    int64(TokenExpiry.Seconds()),
		User:         u,
	}, nil
}

func (s *Service) Refresh(
	ctx context.Context,
	oldRefreshToken string,
) (*TokenPair, error) {
	if oldRefreshToken == "" {
		return nil, ErrInvalidCredential
	}

	newRefreshToken, err := GenerateRefreshToken()
	if err != nil {
		return nil, err
	}

	newRefreshHash := HashRefreshToken(newRefreshToken)
	oldRefreshHash := HashRefreshToken(oldRefreshToken)

	userID, err := s.refreshRepo.Rotate(
		ctx,
		oldRefreshHash,
		newRefreshHash,
		time.Now().Add(RefreshTokenExpiry),
	)
	if err != nil {
		return nil, err
	}

	accessToken, err := s.jwt.GenerateToken(
		fmt.Sprint(userID),
		[]string{},
	)
	if err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		ExpiresIn:    int64(TokenExpiry.Seconds()),
	}, nil
}

func (s *Service) Logout(
	ctx context.Context,
	refreshToken string,
) error {
	if refreshToken == "" {
		return ErrInvalidCredential
	}

	tokenHash := HashRefreshToken(refreshToken)

	return s.refreshRepo.Revoke(ctx, tokenHash)
}

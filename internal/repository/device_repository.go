package repository

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"auth-service/internal/model"
)

var ErrDeviceNotFound = errors.New("device not found")

type DeviceRepository struct {
	db *sql.DB
}

func NewDeviceRepository(db *sql.DB) *DeviceRepository {
	return &DeviceRepository{
		db: db,
	}
}

// HashDeviceID generates a SHA-256 hash from the raw device ID.
func HashDeviceID(deviceID string) string {
	hash := sha256.Sum256([]byte(deviceID))
	return hex.EncodeToString(hash[:])
}

// FindByUserAndDeviceID retrieves a registered device
// using the user ID and raw device ID.
func (r *DeviceRepository) FindByUserAndDeviceID(
	ctx context.Context,
	userID int,
	deviceID string,
) (*model.Device, error) {
	query := `
		SELECT
			id::text,
			user_id,
			device_name,
			browser,
			os,
			COALESCE(last_ip::text, ''),
			last_login_at,
			created_at,
			updated_at
		FROM mydream.user_devices
		WHERE user_id = $1
		  AND device_id_hash = $2
		LIMIT 1
	`

	var device model.Device

	err := r.db.QueryRowContext(
		ctx,
		query,
		userID,
		HashDeviceID(deviceID),
	).Scan(
		&device.ID,
		&device.UserID,
		&device.DeviceName,
		&device.Browser,
		&device.OS,
		&device.LastIP,
		&device.LastLoginAt,
		&device.CreatedAt,
		&device.UpdatedAt,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceNotFound
	}

	if err != nil {
		return nil, fmt.Errorf("find user device: %w", err)
	}

	return &device, nil
}

// Upsert creates a new device or updates an existing device.

func (r *DeviceRepository) Upsert(
	ctx context.Context,
	device *model.Device,
) (bool, error) {
	if device == nil {
		return false, errors.New("device cannot be nil")
	}

	device.DeviceID = strings.TrimSpace(device.DeviceID)

	if device.DeviceID == "" {
		return false, errors.New("device ID cannot be empty")
	}

	if device.UserID <= 0 {
		return false, errors.New("invalid user ID")
	}

	query := `
        INSERT INTO mydream.user_devices (
            user_id,
            device_id_hash,
            device_name,
            browser,
            os,
            last_ip,
            last_login_at,
            updated_at
        )
        VALUES (
            $1, $2, NULLIF($3, ''), NULLIF($4, ''),
            NULLIF($5, ''), NULLIF($6, '')::inet, NOW(), NOW()
        )
        ON CONFLICT (user_id, device_id_hash)
        DO UPDATE SET
            device_name = EXCLUDED.device_name,
            browser = EXCLUDED.browser,
            os = EXCLUDED.os,
            last_ip = EXCLUDED.last_ip,
            last_login_at = NOW(),
            updated_at = NOW()
        RETURNING (xmax = 0) AS is_new
    `

	var isNew bool

	err := r.db.QueryRowContext(
		ctx,
		query,
		device.UserID,
		HashDeviceID(device.DeviceID),
		strings.TrimSpace(device.DeviceName),
		strings.TrimSpace(device.Browser),
		strings.TrimSpace(device.OS),
		strings.TrimSpace(device.LastIP),
	).Scan(&isNew)

	if err != nil {
		return false, fmt.Errorf("upsert user device: %w", err)
	}

	return isNew, nil
}

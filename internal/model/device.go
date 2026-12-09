package model

import "time"

type Device struct {
	ID          string
	UserID      int
	DeviceID    string
	DeviceName  string
	Browser     string
	OS          string
	LastIP      string
	LastLoginAt time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type DeviceInfo struct {
	DeviceID   string
	DeviceName string
	Browser    string
	OS         string
	IP         string
}

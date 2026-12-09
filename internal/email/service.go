package email

import "time"

type Service interface {
	SendVerificationEmail(to, verificationURL string) error

	SendNewDeviceLoginEmail(
		to string,
		deviceName string,
		browser string,
		os string,
		ipAddress string,
		loginTime time.Time,
	) error
}

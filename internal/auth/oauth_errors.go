package auth

import "errors"

var (
	ErrInvalidOAuthToken           = errors.New("invalid OAuth token")
	ErrUnverifiedOAuthEmail        = errors.New("OAuth email is not verified")
	ErrOAuthEmailNotVerified       = errors.New("registered email is not verified")
	ErrOAuthEmailAlreadyRegistered = errors.New("OAuth email already registered")
)

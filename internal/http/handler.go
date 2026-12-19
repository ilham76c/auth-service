package http

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"auth-service/internal/auth"
	"auth-service/internal/model"
	"auth-service/internal/user"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	auth  *auth.Service
	user  *user.Service
	oauth *auth.OAuthService
}

func NewHandler(
	authSvc *auth.Service,
	userSvc *user.Service,
	oauthSvc *auth.OAuthService,
) *Handler {
	return &Handler{
		auth:  authSvc,
		user:  userSvc,
		oauth: oauthSvc,
	}
}

type LoginRequest struct {
	Email    string `json:"email" binding:"required,email"`
	Password string `json:"password" binding:"required"`
	DeviceID string `json:"device_id" binding:"required,uuid"`
}

func (h *Handler) Login(c *gin.Context) {
	var req LoginRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	deviceInfo := model.DeviceInfo{
		DeviceID:   req.DeviceID,
		DeviceName: c.Request.UserAgent(),
		Browser:    "",
		OS:         "",
		IP:         c.ClientIP(),
	}

	tokens, err := h.auth.Login(
		c.Request.Context(),
		req.Email,
		req.Password,
		deviceInfo,
	)

	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid credentials",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"token_type":    "Bearer",
		"expires_in":    tokens.ExpiresIn,
		"user": gin.H{
			"id":        tokens.User.ID,
			"uuid":      tokens.User.UUID,
			"username":  tokens.User.Username,
			"firstname": tokens.User.Firstname,
			"lastname":  tokens.User.Lastname,
			"email":     tokens.User.Email,
			"is_active": tokens.User.IsActive,
		},
	})
}

func (h *Handler) Me(c *gin.Context) {
	claims, exists := c.Get("user")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Unauthorized",
		})
		return
	}

	userClaims, ok := claims.(*auth.Claims)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid token claims",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"user_id": userClaims.Subject,
		"roles":   userClaims.Roles,
	})
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token" binding:"required"`
}

func (h *Handler) Refresh(c *gin.Context) {
	var req RefreshRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	tokens, err := h.auth.Refresh(
		c.Request.Context(),
		req.RefreshToken,
	)

	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid or expired refresh token",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"token_type":    "Bearer",
		"expires_in":    tokens.ExpiresIn,
	})
}

func (h *Handler) Logout(c *gin.Context) {
	var req RefreshRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	err := h.auth.Logout(
		c.Request.Context(),
		req.RefreshToken,
	)

	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid refresh token",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Logged out successfully",
	})
}

type RegisterRequest struct {
	Username  string `json:"username" binding:"required"`
	Firstname string `json:"firstname" binding:"required"`
	Lastname  string `json:"lastname" binding:"required"`
	Email     string `json:"email" binding:"required,email"`
	Password  string `json:"password" binding:"required"`
}

func (h *Handler) Register(c *gin.Context) {
	var req RegisterRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	result, err := h.user.Register(
		c.Request.Context(),
		user.RegistrationInput{
			Username:  req.Username,
			Firstname: req.Firstname,
			Lastname:  req.Lastname,
			Email:     req.Email,
			Password:  req.Password,
		},
	)

	if err != nil {
		switch {
		case errors.Is(err, user.ErrInvalidRegistration):
			c.JSON(http.StatusBadRequest, gin.H{
				"error": err.Error(),
			})

		case errors.Is(err, user.ErrUsernameAlreadyExists),
			errors.Is(err, user.ErrEmailAlreadyExists):
			c.JSON(http.StatusConflict, gin.H{
				"error": err.Error(),
			})

		default:
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "Registration failed",
			})
		}
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"message":                   "Registration successful. Please check your email to verify your account.",
		"user_id":                   result.UserID,
		"uuid":                      result.UUID,
		"registration_status_token": result.RegistrationStatusToken,
	})
}

type VerifyEmailRequest struct {
	Token string `json:"token" binding:"required"`
}

func (h *Handler) VerifyEmail(c *gin.Context) {
	var req VerifyEmailRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	err := h.user.VerifyEmail(
		c.Request.Context(),
		req.Token,
	)

	switch {
	case err == nil:
		c.JSON(http.StatusOK, gin.H{
			"message": "Email verified successfully",
		})

	case errors.Is(err, user.ErrVerificationTokenNotFound),
		errors.Is(err, user.ErrVerificationTokenExpired),
		errors.Is(err, user.ErrVerificationTokenUsed):
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid, expired, or already used verification token",
		})

	case errors.Is(err, user.ErrInvalidRegistration):
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Verification token is required",
		})

	default:
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Email verification failed",
		})
	}
}

type ResendVerificationRequest struct {
	Email string `json:"email" binding:"required,email"`
}

func (h *Handler) ResendVerification(c *gin.Context) {
	var req ResendVerificationRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	err := h.user.ResendVerification(
		c.Request.Context(),
		req.Email,
	)

	if errors.Is(err, user.ErrInvalidRegistration) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid email address",
		})
		return
	}

	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Unable to process verification request",
		})
		return
	}

	// Generic response to prevent account enumeration.
	c.JSON(http.StatusOK, gin.H{
		"message": "If the account requires verification, a verification email will be sent.",
	})
}

type OAuthLoginRequest struct {
	Provider    string `json:"provider" binding:"required"`
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
}

func (h *Handler) OAuthLogin(c *gin.Context) {
	var req OAuthLoginRequest

	if err := c.ShouldBindJSON(&req); err != nil {
		log.Printf(
			"[OAuthLogin] ShouldBindJSON error: %T - %v",
			err,
			err,
		)

		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Invalid request body",
		})
		return
	}

	var (
		tokens *auth.TokenPair
		err    error
	)

	switch req.Provider {
	case "google":
		if req.IDToken == "" {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "Google ID token is required",
			})
			return
		}

		tokens, err = h.oauth.LoginWithGoogle(
			c.Request.Context(),
			req.IDToken,
		)

	case "github":
		if req.AccessToken == "" {
			c.JSON(http.StatusBadRequest, gin.H{
				"error": "GitHub access token is required",
			})
			return
		}

		tokens, err = h.oauth.LoginWithGitHub(
			c.Request.Context(),
			req.AccessToken,
		)

	default:
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Unsupported OAuth provider",
		})
		return
	}

	// Handle authentication errors.
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidOAuthToken):
			log.Printf(
				"[OAuthLogin] provider=%s: invalid OAuth token",
				req.Provider,
			)

			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid OAuth identity",
			})

		case errors.Is(err, auth.ErrUnverifiedOAuthEmail):
			log.Printf(
				"[OAuthLogin] provider=%s: unverified OAuth email",
				req.Provider,
			)

			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid OAuth identity",
			})

		case errors.Is(err, auth.ErrOAuthEmailNotVerified):
			log.Printf(
				"[OAuthLogin] provider=%s: existing email is not verified",
				req.Provider,
			)

			c.JSON(http.StatusConflict, gin.H{
				"error": "Email is not verified. Please verify your email before signing in with OAuth.",
			})

		case errors.Is(err, auth.ErrOAuthEmailAlreadyRegistered):
			log.Printf(
				"[OAuthLogin] provider=%s: email already registered",
				req.Provider,
			)

			c.JSON(http.StatusConflict, gin.H{
				"error": "Email already registered. Please login using your existing method.",
			})

		default:
			log.Printf(
				"[OAuthLogin] provider=%s internal error: %+v",
				req.Provider,
				err,
			)

			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "OAuth authentication failed",
			})
		}

		// Important: stop after sending the error response.
		return
	}

	// Validate successful authentication response.
	if tokens == nil || tokens.User == nil {
		log.Printf(
			"[OAuthLogin] provider=%s returned empty token response",
			req.Provider,
		)

		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "OAuth authentication failed",
		})
		return
	}

	// Return authentication tokens and user information.
	c.JSON(http.StatusOK, gin.H{
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"token_type":    "Bearer",
		"expires_in":    tokens.ExpiresIn,
		"user": gin.H{
			"id":        tokens.User.ID,
			"uuid":      tokens.User.UUID,
			"username":  tokens.User.Username,
			"firstname": tokens.User.Firstname,
			"lastname":  tokens.User.Lastname,
			"email":     tokens.User.Email,
			"is_active": tokens.User.IsActive,
		},
	})
}

func (h *Handler) VerificationStatus(c *gin.Context) {
	authHeader := c.GetHeader("Authorization")

	const bearerPrefix = "Bearer "

	if !strings.HasPrefix(authHeader, bearerPrefix) {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Missing or invalid authorization token",
		})
		return
	}

	token := strings.TrimSpace(
		strings.TrimPrefix(authHeader, bearerPrefix),
	)

	if token == "" {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Missing or invalid authorization token",
		})
		return
	}

	verified, err := h.user.IsRegistrationStatusVerified(
		c.Request.Context(),
		token,
	)
	if err != nil {
		log.Printf("[VerificationStatus] error: %v", err)

		c.JSON(http.StatusInternalServerError, gin.H{
			"error": "Failed to check verification status",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"verified": verified,
	})
}

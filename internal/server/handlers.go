package server

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"osv-web/internal/scanner"
)

// mapErrorToStatus maps a scanner error to an HTTP status code.
func mapErrorToStatus(err error) int {
	var scanErr *scanner.ScanError
	if errors.As(err, &scanErr) {
		switch scanErr.Code {
		case scanner.ErrCodeValidation:
			return http.StatusBadRequest
		case scanner.ErrCodeNotFound:
			return http.StatusNotFound
		case scanner.ErrCodeTimeout:
			return http.StatusGatewayTimeout
		case scanner.ErrCodeRateLimit:
			return http.StatusTooManyRequests
		case scanner.ErrCodeSizeLimitExceeded:
			return http.StatusRequestEntityTooLarge
		case scanner.ErrCodeUnavailable:
			return http.StatusServiceUnavailable
		case scanner.ErrCodeAuthRequired:
			return http.StatusForbidden
		default:
			return http.StatusInternalServerError
		}
	}

	// Check for validation errors (legacy type)
	if _, ok := err.(scanner.ValidationErrors); ok {
		return http.StatusBadRequest
	}

	return http.StatusInternalServerError
}

// errorResponse creates an error response from an error.
func errorResponse(err error) gin.H {
	var scanErr *scanner.ScanError
	if errors.As(err, &scanErr) {
		return gin.H{
			"error":   scanErr.Message,
			"code":    string(scanErr.Code),
			"details": unwrapErrorMessage(scanErr.Err),
		}
	}

	// Check for validation errors (legacy type)
	if validationErrors, ok := err.(scanner.ValidationErrors); ok {
		return gin.H{
			"error":  "Validation failed",
			"code":   "VALIDATION_ERROR",
			"errors": validationErrors,
		}
	}

	return gin.H{
		"error": err.Error(),
	}
}

func unwrapErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// scanSourceHandler handles POST /api/v1/scan/source requests.
func (s *Server) scanSourceHandler(c *gin.Context) {
	var req scanner.ScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "Invalid request body",
			"code":    "INVALID_JSON",
			"details": err.Error(),
		})
		return
	}

	// Enforce scan type for this endpoint
	req.ScanType = scanner.ScanTypeSource

	result, err := s.scanner.ScanSource(c.Request.Context(), &req)
	if err != nil {
		status := mapErrorToStatus(err)
		c.JSON(status, errorResponse(err))
		return
	}

	c.JSON(http.StatusOK, result)
}

// scanContainerHandler handles POST /api/v1/scan/container requests.
func (s *Server) scanContainerHandler(c *gin.Context) {
	var req struct {
		Image string `json:"image" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "Invalid request body",
			"code":    "INVALID_JSON",
			"details": err.Error(),
		})
		return
	}

	result, err := s.scanner.ScanContainer(c.Request.Context(), req.Image)
	if err != nil {
		status := mapErrorToStatus(err)
		c.JSON(status, errorResponse(err))
		return
	}

	c.JSON(http.StatusOK, result)
}

// scanLicenseHandler handles POST /api/v1/scan/license requests.
func (s *Server) scanLicenseHandler(c *gin.Context) {
	var req scanner.ScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "Invalid request body",
			"code":    "INVALID_JSON",
			"details": err.Error(),
		})
		return
	}

	// Enforce scan type for this endpoint
	req.ScanType = scanner.ScanTypeLicense

	result, err := s.scanner.ScanLicense(c.Request.Context(), &req)
	if err != nil {
		status := mapErrorToStatus(err)
		c.JSON(status, errorResponse(err))
		return
	}

	c.JSON(http.StatusOK, result)
}

// getVulnerabilityHandler handles GET /api/v1/vulnerability/:id requests.
func (s *Server) getVulnerabilityHandler(c *gin.Context) {
	id := c.Param("id")
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "Vulnerability ID is required",
			"code":  "MISSING_PARAMETER",
		})
		return
	}

	vuln, err := s.scanner.GetVulnerability(c.Request.Context(), id)
	if err != nil {
		status := mapErrorToStatus(err)
		c.JSON(status, errorResponse(err))
		return
	}

	c.JSON(http.StatusOK, vuln)
}

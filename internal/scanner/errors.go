package scanner

import (
	"errors"
	"fmt"
)

// ErrorCode represents a category of scanner errors.
type ErrorCode string

const (
	// ErrCodeValidation indicates invalid input.
	ErrCodeValidation ErrorCode = "VALIDATION_ERROR"
	// ErrCodeCloneFailed indicates repository cloning failed.
	ErrCodeCloneFailed ErrorCode = "CLONE_FAILED"
	// ErrCodeScanFailed indicates the scan operation failed.
	ErrCodeScanFailed ErrorCode = "SCAN_FAILED"
	// ErrCodeNotFound indicates a resource was not found.
	ErrCodeNotFound ErrorCode = "NOT_FOUND"
	// ErrCodeTimeout indicates an operation timed out.
	ErrCodeTimeout ErrorCode = "TIMEOUT"
	// ErrCodeRateLimit indicates rate limiting by external service.
	ErrCodeRateLimit ErrorCode = "RATE_LIMIT"
	// ErrCodeUnavailable indicates the scanner is not available.
	ErrCodeUnavailable ErrorCode = "UNAVAILABLE"
	// ErrCodeSizeLimitExceeded indicates a size limit was exceeded.
	ErrCodeSizeLimitExceeded ErrorCode = "SIZE_LIMIT_EXCEEDED"
	// ErrCodeAuthRequired indicates authentication is required (e.g. valid private repo).
	ErrCodeAuthRequired ErrorCode = "AUTH_REQUIRED"
)

// ScanError represents a scanner-specific error with context.
type ScanError struct {
	Code    ErrorCode
	Message string
	Err     error // Underlying error, if any
}

// Error implements the error interface.
func (e *ScanError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

// Unwrap returns the underlying error for errors.Is and errors.As.
func (e *ScanError) Unwrap() error {
	return e.Err
}

// Is reports whether target matches this error.
func (e *ScanError) Is(target error) bool {
	var t *ScanError
	if errors.As(target, &t) {
		return e.Code == t.Code
	}
	return false
}

// NewScanError creates a new ScanError.
func NewScanError(code ErrorCode, message string, err error) *ScanError {
	return &ScanError{
		Code:    code,
		Message: message,
		Err:     err,
	}
}

// Convenience constructors for common errors

// ErrValidation creates a validation error.
func ErrValidation(message string) *ScanError {
	return NewScanError(ErrCodeValidation, message, nil)
}

// ErrCloneFailed creates a clone failure error.
func ErrCloneFailed(message string, err error) *ScanError {
	return NewScanError(ErrCodeCloneFailed, message, err)
}

// ErrAuthRequired creates an authentication required error.
func ErrAuthRequired(message string) *ScanError {
	return NewScanError(ErrCodeAuthRequired, message, nil)
}

// ErrScanFailed creates a scan failure error.
func ErrScanFailed(message string, err error) *ScanError {
	return NewScanError(ErrCodeScanFailed, message, err)
}

// ErrNotFound creates a not found error.
func ErrNotFound(resource, id string) *ScanError {
	return NewScanError(ErrCodeNotFound, fmt.Sprintf("%s not found: %s", resource, id), nil)
}

// ErrTimeout creates a timeout error.
func ErrTimeout(operation string) *ScanError {
	return NewScanError(ErrCodeTimeout, fmt.Sprintf("%s timed out", operation), nil)
}

// ErrUnavailable creates an unavailable error.
func ErrUnavailable(service string) *ScanError {
	return NewScanError(ErrCodeUnavailable, fmt.Sprintf("%s is not available", service), nil)
}

// ErrSizeLimit creates a size limit exceeded error.
func ErrSizeLimit(actual, limit int64, unit string) *ScanError {
	return NewScanError(
		ErrCodeSizeLimitExceeded,
		fmt.Sprintf("size limit exceeded: %d %s (max: %d %s)", actual, unit, limit, unit),
		nil,
	)
}

// IsValidationError checks if an error is a validation error.
func IsValidationError(err error) bool {
	var scanErr *ScanError
	return errors.As(err, &scanErr) && scanErr.Code == ErrCodeValidation
}

// IsNotFoundError checks if an error is a not found error.
func IsNotFoundError(err error) bool {
	var scanErr *ScanError
	return errors.As(err, &scanErr) && scanErr.Code == ErrCodeNotFound
}

// IsTimeoutError checks if an error is a timeout error.
func IsTimeoutError(err error) bool {
	var scanErr *ScanError
	return errors.As(err, &scanErr) && scanErr.Code == ErrCodeTimeout
}

// GetErrorCode extracts the error code from a ScanError, or returns empty string.
func GetErrorCode(err error) ErrorCode {
	var scanErr *ScanError
	if errors.As(err, &scanErr) {
		return scanErr.Code
	}
	return ""
}

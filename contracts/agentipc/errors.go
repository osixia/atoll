package agentipc

import (
	"errors"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Error is an error of osixia-atoll-agent with what the interface decides on: its
// code and the value of a form it refuses (ARCHITECTURE.md 7.2), the
// message staying only what the person reads. osixia-atoll-agent makes it where the
// error is born; Client.Call gives it back as the response carries it.
type Error struct {
	Message string
	Code    agentv1.ErrorCode
	Field   agentv1.ErrorField
}

func (e *Error) Error() string { return e.Message }

// CodeError is the error message with code.
func CodeError(code agentv1.ErrorCode, message string) error {
	return &Error{Message: message, Code: code}
}

// FieldError is the error message refusing the value field of a form.
func FieldError(field agentv1.ErrorField, message string) error {
	return &Error{Message: message, Field: field}
}

// SetError puts err in response: its whole message, and the code and the
// field of the Error it wraps, if any; nil clears all three.
func SetError(response *agentv1.Response, err error) {
	response.Error, response.ErrorCode, response.ErrorField = "", agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED, agentv1.ErrorField_ERROR_FIELD_UNSPECIFIED
	if err == nil {
		return
	}
	response.Error = err.Error()
	var e *Error
	if errors.As(err, &e) {
		response.ErrorCode, response.ErrorField = e.Code, e.Field
	}
}

// ErrorCodeOf is the code of err, unspecified for an error without.
func ErrorCodeOf(err error) agentv1.ErrorCode {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return agentv1.ErrorCode_ERROR_CODE_UNSPECIFIED
}

// ErrorFieldOf is the value of a form err refuses, unspecified for none.
func ErrorFieldOf(err error) agentv1.ErrorField {
	var e *Error
	if errors.As(err, &e) {
		return e.Field
	}
	return agentv1.ErrorField_ERROR_FIELD_UNSPECIFIED
}

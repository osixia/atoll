package agentipc

import (
	"errors"
	"log"
	"strings"
	"unicode"
	"unicode/utf8"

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
	// cause is the technical error Message stands for (Explain).
	cause error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

// NotSaved is what the person reads when a write on the disk failed.
const NotSaved = "Osixia Atoll n’a pas pu l’enregistrer. Réessayez."

// Explain gives message to the person in place of err, a technical error of
// libvirt, a system VM, a file or a program: err goes to the log, bounded,
// after what was done, and stays wrapped for the code that decides on it. An
// error already made for the person is kept, but NotSaved gives way to a
// message that says more; nil stays nil.
func Explain(what, message string, err error) error {
	if err == nil {
		return nil
	}
	if e, ok := err.(*Error); ok {
		if e.Message != NotSaved {
			return e
		}
		return Shown(message, err)
	}
	log.Printf("%s: %.600q", what, err.Error())
	return Shown(message, err)
}

// Tell is Explain for a long operation, whose errors come from many layers: one
// that already reads as a message for the person, whole sentences, is kept.
// Only what is shown depends on it, never what is decided.
func Tell(what, message string, err error) error {
	if err == nil || sentences(err.Error()) {
		return err
	}
	return Explain(what, message, err)
}

// sentences tells whether each line of text ends as a sentence and begins with
// a capital letter, or with a name a person typed, French then showing in its
// apostrophe: the errors of Go, of the commands and of our own checks do not.
func sentences(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		first, _ := utf8.DecodeRuneInString(line)
		if line == "" || !unicode.IsUpper(first) && !strings.Contains(line, "’") || !strings.ContainsAny(line[len(line)-1:], ".!?") {
			return false
		}
	}
	return true
}

// Shown is Explain for an error already in the log.
func Shown(message string, err error) error {
	return &Error{Message: message, Code: ErrorCodeOf(err), Field: ErrorFieldOf(err), cause: err}
}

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

// Package strict decodes Protobuf messages received from untrusted peers.
//
// Protobuf keeps unknown fields and accepts unknown enum values by default.
// Both are refused here so that a peer cannot smuggle data the contract does
// not describe.
package strict

import (
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var ErrUnknownField = errors.New("unknown field")

// Unmarshal decodes b into m and rejects unknown fields and enum values.
func Unmarshal(b []byte, m proto.Message) error {
	if err := proto.Unmarshal(b, m); err != nil {
		return err
	}
	return Check(m.ProtoReflect())
}

// Check walks a decoded message and its nested messages.
func Check(m protoreflect.Message) error {
	if len(m.GetUnknown()) > 0 {
		return fmt.Errorf("%s: %w", m.Descriptor().FullName(), ErrUnknownField)
	}
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList():
			list := v.List()
			for i := 0; i < list.Len() && err == nil; i++ {
				err = checkValue(fd, list.Get(i))
			}
		case fd.IsMap():
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
				err = checkValue(fd.MapValue(), mv)
				return err == nil
			})
		default:
			err = checkValue(fd, v)
		}
		return err == nil
	})
	return err
}

func checkValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) error {
	switch fd.Kind() {
	case protoreflect.EnumKind:
		if fd.Enum().Values().ByNumber(v.Enum()) == nil {
			return fmt.Errorf("%s: unknown enum value %d", fd.FullName(), v.Enum())
		}
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return Check(v.Message())
	}
	return nil
}

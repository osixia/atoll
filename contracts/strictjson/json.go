// Package strictjson decodes one complete JSON value, with no unknown fields
// or repeated object keys. Callers bound the input size before decoding.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Unmarshal validates before assigning to dst. Escaped spellings of a key
// count as the same key. Nesting is bounded independently of input size.
func Unmarshal(data []byte, dst any) error {
	if !json.Valid(data) {
		return errors.New("invalid JSON document")
	}
	type frame struct {
		object, key bool
		seen        map[string]bool
	}
	var stack []frame
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if len(stack) >= 64 {
					return errors.New("JSON nesting too deep")
				}
				f := frame{object: delim == '{', key: delim == '{'}
				if f.object {
					f.seen = map[string]bool{}
				}
				stack = append(stack, f)
				continue
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		} else if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.object && top.key {
				key, ok := token.(string)
				if !ok || top.seen[key] {
					return errors.New("repeated JSON object key")
				}
				top.seen[key] = true
				top.key = false
				continue
			}
		}
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].key = true
		}
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("data after JSON document")
	}
	return nil
}

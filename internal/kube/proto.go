package kube

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
)

// kubectl sends questions about its rights as protobuf. Only the few fields
// that matter here are read.

var protoMagic = []byte("k8s\x00")

var errProto = errors.New("damaged message")

// fields calls f for every length-delimited field of a message.
func fields(b []byte, f func(num uint64, val []byte)) error {
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return errProto
		}
		b = b[n:]
		switch tag & 7 {
		case 0:
			if _, n = binary.Uvarint(b); n <= 0 {
				return errProto
			}
			b = b[n:]
		case 1, 5:
			size := map[uint64]int{1: 8, 5: 4}[tag&7]
			if len(b) < size {
				return errProto
			}
			b = b[size:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return errProto
			}
			f(tag>>3, b[n:n+int(l)])
			b = b[n+int(l):]
		default:
			return errProto
		}
	}
	return nil
}

func sub(b []byte, num uint64) (out []byte, err error) {
	err = fields(b, func(n uint64, v []byte) {
		if n == num {
			out = v
		}
	})
	return out, err
}

type attributes struct{ Namespace, Verb, Group, Resource, Subresource, Name string }

type question struct {
	Spec struct {
		Namespace          string      `json:"namespace"`
		ResourceAttributes *attributes `json:"resourceAttributes"`
	} `json:"spec"`
}

// ask reads the question of kind plural in either format.
func ask(plural string, body []byte) (q question, err error) {
	raw, ok := bytes.CutPrefix(body, protoMagic)
	if !ok {
		return q, json.Unmarshal(body, &q)
	}
	msg, err := sub(raw, 2) // the object inside the envelope
	if err != nil {
		return q, err
	}
	spec, err := sub(msg, 2)
	if err != nil || spec == nil {
		return q, err
	}
	first, err := sub(spec, 1)
	if err != nil {
		return q, err
	}
	if plural == "selfsubjectrulesreviews" {
		q.Spec.Namespace = string(first)
		return q, nil
	}
	if first == nil {
		return q, nil
	}
	a := &attributes{}
	q.Spec.ResourceAttributes = a
	return q, fields(first, func(n uint64, v []byte) {
		switch n {
		case 1:
			a.Namespace = string(v)
		case 2:
			a.Verb = string(v)
		case 3:
			a.Group = string(v)
		case 5:
			a.Resource = string(v)
		case 6:
			a.Subresource = string(v)
		case 7:
			a.Name = string(v)
		}
	})
}

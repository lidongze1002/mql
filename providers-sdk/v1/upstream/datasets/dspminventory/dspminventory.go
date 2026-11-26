// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package dspminventory is the record schema of the data-inventory dataset
// (proto package mondoo.datasets.dspm_inventory.v1) and the helpers that
// write and read its protobuf-delimited form.
package dspminventory

//go:generate protoc --plugin=protoc-gen-go=../../../../../scripts/protoc/protoc-gen-go --plugin=protoc-gen-go-vtproto=../../../../../scripts/protoc/protoc-gen-go-vtproto --go_out=. --go_opt=paths=source_relative --go-vtproto_out=. --go-vtproto_opt=paths=source_relative --go-vtproto_opt=features=marshal+unmarshal+size dspm_inventory.proto

import (
	"bufio"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Limits of one dataset upload. Write refuses to produce, and Read refuses
// to accept, a dataset over any of them.
const (
	// MaxRecordBytes is the largest encoded size of one record.
	MaxRecordBytes = 1 << 20
	MaxEntities    = 10_000
	MaxFields      = 100_000
	MaxStoreRefs   = 1_000
	MaxFlows       = 100_000
)

// ErrLimit is returned, wrapped, when a dataset is over one of the limits.
var ErrLimit = errors.New("dspm inventory over limit")

// Sort orders records into the canonical order of a dataset: entities, then
// fields, then store references, then flows. Entities are ordered by (file,
// name), fields by (entity file, entity, name), store references by (file,
// line, kind, identifier) and flows by (file, line, rule id). The sort is
// stable, so records equal on those keys keep their order. Two producers that
// build the same records in the same order write the same bytes.
func Sort(records []*Record) {
	slices.SortStableFunc(records, compareRecords)
}

func kindRank(r *Record) int {
	switch r.GetRecord().(type) {
	case *Record_Entity:
		return 0
	case *Record_Field:
		return 1
	case *Record_StoreRef:
		return 2
	case *Record_Flow:
		return 3
	default:
		return 4
	}
}

func compareRecords(a, b *Record) int {
	if c := cmp.Compare(kindRank(a), kindRank(b)); c != 0 {
		return c
	}
	switch {
	case a.GetEntity() != nil:
		x, y := a.GetEntity(), b.GetEntity()
		return cmp.Or(
			cmp.Compare(x.GetFile(), y.GetFile()),
			cmp.Compare(x.GetName(), y.GetName()),
		)
	case a.GetField() != nil:
		x, y := a.GetField(), b.GetField()
		return cmp.Or(
			cmp.Compare(x.GetEntityFile(), y.GetEntityFile()),
			cmp.Compare(x.GetEntity(), y.GetEntity()),
			cmp.Compare(x.GetName(), y.GetName()),
		)
	case a.GetStoreRef() != nil:
		x, y := a.GetStoreRef(), b.GetStoreRef()
		return cmp.Or(
			cmp.Compare(x.GetFile(), y.GetFile()),
			cmp.Compare(x.GetLine(), y.GetLine()),
			cmp.Compare(x.GetKind(), y.GetKind()),
			cmp.Compare(x.GetIdentifier(), y.GetIdentifier()),
		)
	case a.GetFlow() != nil:
		x, y := a.GetFlow(), b.GetFlow()
		return cmp.Or(
			cmp.Compare(x.GetFile(), y.GetFile()),
			cmp.Compare(x.GetLine(), y.GetLine()),
			cmp.Compare(x.GetRuleId(), y.GetRuleId()),
		)
	}
	return 0
}

// counter enforces the per-kind limits while a dataset is written or read.
type counter struct {
	entities, fields, storeRefs, flows int
}

func (c *counter) add(r *Record) error {
	var n, limit int
	var kind string
	switch r.GetRecord().(type) {
	case *Record_Entity:
		c.entities++
		n, limit, kind = c.entities, MaxEntities, "entities"
	case *Record_Field:
		c.fields++
		n, limit, kind = c.fields, MaxFields, "fields"
	case *Record_StoreRef:
		c.storeRefs++
		n, limit, kind = c.storeRefs, MaxStoreRefs, "store references"
	case *Record_Flow:
		c.flows++
		n, limit, kind = c.flows, MaxFlows, "flows"
	default:
		// A record kind this version does not know, from a newer producer.
		// It counts toward no limit; its size is still bounded.
		return nil
	}
	if n > limit {
		return fmt.Errorf("%w: more than %d %s", ErrLimit, limit, kind)
	}
	return nil
}

// Write writes records to w, each as its encoded bytes prefixed with their
// length as a uvarint, in the order given (call Sort first for the canonical
// order). It returns the lowercase hex SHA-256 of the bytes written, the
// dataset's content digest. It refuses a dataset over a limit before writing
// the record that crosses it.
func Write(w io.Writer, records []*Record) (string, error) {
	h := sha256.New()
	out := io.MultiWriter(w, h)
	var c counter
	var prefix [binary.MaxVarintLen64]byte
	for i, r := range records {
		if err := c.add(r); err != nil {
			return "", err
		}
		data, err := r.MarshalVT()
		if err != nil {
			return "", fmt.Errorf("dspm inventory: encode record %d: %w", i, err)
		}
		if len(data) > MaxRecordBytes {
			return "", fmt.Errorf("%w: record %d is %d bytes, more than %d", ErrLimit, i, len(data), MaxRecordBytes)
		}
		n := binary.PutUvarint(prefix[:], uint64(len(data)))
		if _, err := out.Write(prefix[:n]); err != nil {
			return "", err
		}
		if _, err := out.Write(data); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Read reads a dataset written by Write. It refuses a record whose length
// prefix is over MaxRecordBytes before reading it, and a dataset over any
// per-kind limit. A dataset that ends inside a record is an error.
func Read(r io.Reader) ([]*Record, error) {
	br := bufio.NewReader(r)
	var c counter
	var out []*Record
	for i := 0; ; i++ {
		size, err := binary.ReadUvarint(br)
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			if err == io.ErrUnexpectedEOF {
				return nil, fmt.Errorf("dspm inventory: record %d: truncated length prefix", i)
			}
			return nil, fmt.Errorf("dspm inventory: record %d: %w", i, err)
		}
		if size > MaxRecordBytes {
			return nil, fmt.Errorf("%w: record %d is %d bytes, more than %d", ErrLimit, i, size, MaxRecordBytes)
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(br, data); err != nil {
			return nil, fmt.Errorf("dspm inventory: record %d: truncated: %w", i, err)
		}
		rec := &Record{}
		if err := rec.UnmarshalVT(data); err != nil {
			return nil, fmt.Errorf("dspm inventory: record %d: %w", i, err)
		}
		if err := c.add(rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
}

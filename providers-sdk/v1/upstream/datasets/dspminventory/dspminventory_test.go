// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package dspminventory

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"
)

func entity(file, name string) *Record {
	return &Record{Record: &Record_Entity{Entity: &Entity{File: file, Name: name, Language: "go"}}}
}

func field(entityFile, ent, name string) *Record {
	return &Record{Record: &Record_Field{Field: &Field{EntityFile: entityFile, Entity: ent, Name: name, Category: "PII", Confidence: "HIGH"}}}
}

func storeRef(file string, line uint32, kind StoreRefKind, id string) *Record {
	return &Record{Record: &Record_StoreRef{StoreRef: &StoreRef{File: file, Line: line, Kind: kind, Identifier: id}}}
}

func flow(file string, line uint32, rule string) *Record {
	return &Record{Record: &Record_Flow{Flow: &Flow{File: file, Line: line, RuleId: rule, Field: "email", Sink: "logs"}}}
}

// sample is a small inventory: an entity mapped to a table, a field mapped
// to a column, a resolved declared bucket, a connection URL already reduced
// by the producer, an unresolved reference and a flow.
// Synthetic: shapes of the records a code scanner writes; no producer sends
// these yet.
func sample() []*Record {
	return []*Record{
		{Record: &Record_Flow{Flow: &Flow{RuleId: "go-pii-to-log", FindingFingerprint: "fp-1", Field: "Email", Entity: "User", Category: "PII", Sink: "logs", File: "api/user.go", Line: 40}}},
		{Record: &Record_StoreRef{StoreRef: &StoreRef{Kind: StoreRefKind_STORE_REF_KIND_DECLARES, Identifier: "acme-logs", ResourceAddress: "module.data.aws_s3_bucket.logs", ResourceType: "aws_s3_bucket", RootModuleDir: "infra", Resolved: true, Resolution: Resolution_RESOLUTION_LITERAL, File: "infra/modules/data/main.tf", Line: 3}}},
		{Record: &Record_StoreRef{StoreRef: &StoreRef{Kind: StoreRefKind_STORE_REF_KIND_CONNECTS_TO, Identifier: "postgres://db.example.com:5432/app", Scheme: "postgres", Host: "db.example.com", Port: 5432, Database: "app", Resolved: true, Resolution: Resolution_RESOLUTION_LITERAL, File: ".env", Line: 1}}},
		{Record: &Record_StoreRef{StoreRef: &StoreRef{Kind: StoreRefKind_STORE_REF_KIND_CONNECTS_TO, Scheme: "postgresql", UnresolvedReason: UnresolvedReason_UNRESOLVED_REASON_ERB, File: "config/database.yml", Line: 12}}},
		{Record: &Record_Field{Field: &Field{Entity: "User", EntityFile: "models/user.go", Name: "Email", Column: "email_addr", Category: "PII", Confidence: "HIGH", File: "models/user.go", Line: 4}}},
		{Record: &Record_Entity{Entity: &Entity{Name: "User", Language: "go", File: "models/user.go", Table: "app_users", TableSource: TableSource_TABLE_SOURCE_MAPPING, Subject: "customer", Line: 2}}},
	}
}

func TestSort(t *testing.T) {
	recs := []*Record{
		flow("b.go", 2, "r1"),
		storeRef("b.tf", 1, StoreRefKind_STORE_REF_KIND_DECLARES, "z"),
		field("m.go", "User", "phone"),
		field("m.go", "Admin", "zip"),
		entity("m.go", "User"),
		flow("a.go", 9, "r2"),
		storeRef("a.tf", 7, StoreRefKind_STORE_REF_KIND_CONNECTS_TO, "a"),
		storeRef("a.tf", 7, StoreRefKind_STORE_REF_KIND_DECLARES, "b"),
		field("m.go", "User", "email"),
		entity("a.go", "Zed"),
		flow("a.go", 9, "r1"),
		field("a.go", "Zed", "ssn"),
	}
	Sort(recs)

	var got []string
	for _, r := range recs {
		switch x := r.GetRecord().(type) {
		case *Record_Entity:
			got = append(got, "entity "+x.Entity.GetFile()+" "+x.Entity.GetName())
		case *Record_Field:
			got = append(got, "field "+x.Field.GetEntityFile()+" "+x.Field.GetEntity()+" "+x.Field.GetName())
		case *Record_StoreRef:
			got = append(got, fmt.Sprintf("store %s:%d %s %s", x.StoreRef.GetFile(), x.StoreRef.GetLine(), x.StoreRef.GetKind(), x.StoreRef.GetIdentifier()))
		case *Record_Flow:
			got = append(got, fmt.Sprintf("flow %s:%d %s", x.Flow.GetFile(), x.Flow.GetLine(), x.Flow.GetRuleId()))
		}
	}
	assert.Equal(t, []string{
		"entity a.go Zed",
		"entity m.go User",
		"field a.go Zed ssn",
		"field m.go Admin zip",
		"field m.go User email",
		"field m.go User phone",
		"store a.tf:7 STORE_REF_KIND_DECLARES b",
		"store a.tf:7 STORE_REF_KIND_CONNECTS_TO a",
		"store b.tf:1 STORE_REF_KIND_DECLARES z",
		"flow a.go:9 r1",
		"flow a.go:9 r2",
		"flow b.go:2 r1",
	}, got)
}

func TestWriteReadRoundTrip(t *testing.T) {
	recs := sample()
	Sort(recs)

	var buf bytes.Buffer
	digest, err := Write(&buf, recs)
	require.NoError(t, err)

	sum := sha256.Sum256(buf.Bytes())
	assert.Equal(t, hex.EncodeToString(sum[:]), digest, "the digest is the SHA-256 of the bytes written")

	got, err := Read(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	require.Len(t, got, len(recs))
	for i := range recs {
		assert.True(t, proto.Equal(recs[i], got[i]), "record %d", i)
	}

	// Same records, same bytes.
	var again bytes.Buffer
	digest2, err := Write(&again, recs)
	require.NoError(t, err)
	assert.Equal(t, digest, digest2)
}

// TestWriteIsProtobufDelimited reads Write's output with the protobuf
// library's own delimited reader, so the framing is the standard one any
// consumer can read without this package.
func TestWriteIsProtobufDelimited(t *testing.T) {
	recs := sample()
	var buf bytes.Buffer
	_, err := Write(&buf, recs)
	require.NoError(t, err)

	br := bufio.NewReader(&buf)
	for i := range recs {
		r := &Record{}
		require.NoError(t, protodelim.UnmarshalFrom(br, r), "record %d", i)
		assert.True(t, proto.Equal(recs[i], r), "record %d", i)
	}
	_, err = br.ReadByte()
	assert.Equal(t, io.EOF, err)
}

// delimited writes records with the protobuf library's delimited writer,
// bypassing Write's limits, to build inputs Read must refuse.
func delimited(t *testing.T, recs []*Record) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range recs {
		_, err := protodelim.MarshalTo(&buf, r)
		require.NoError(t, err)
	}
	return buf.Bytes()
}

func TestStoreRefLimit(t *testing.T) {
	recs := make([]*Record, 0, MaxStoreRefs+1)
	for i := range MaxStoreRefs + 1 {
		recs = append(recs, storeRef("main.tf", uint32(i+1), StoreRefKind_STORE_REF_KIND_DECLARES, fmt.Sprintf("b%d", i)))
	}

	_, err := Write(io.Discard, recs)
	assert.True(t, errors.Is(err, ErrLimit), "Write: %v", err)

	_, err = Read(bytes.NewReader(delimited(t, recs)))
	assert.True(t, errors.Is(err, ErrLimit), "Read: %v", err)

	// At the limit is fine.
	_, err = Read(bytes.NewReader(delimited(t, recs[:MaxStoreRefs])))
	assert.NoError(t, err)
}

func TestEntityLimit(t *testing.T) {
	recs := make([]*Record, 0, MaxEntities+1)
	for i := range MaxEntities + 1 {
		recs = append(recs, entity("m.go", fmt.Sprintf("E%d", i)))
	}
	_, err := Read(bytes.NewReader(delimited(t, recs)))
	assert.True(t, errors.Is(err, ErrLimit), "Read: %v", err)
}

func TestReadRefusesOversizedRecordBeforeReadingIt(t *testing.T) {
	// A length prefix just over the limit and no body: Read must refuse on
	// the prefix, not try to read (or allocate) the body.
	var prefix [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(prefix[:], MaxRecordBytes+1)
	_, err := Read(bytes.NewReader(prefix[:n]))
	assert.True(t, errors.Is(err, ErrLimit), "Read: %v", err)
}

func TestReadTruncated(t *testing.T) {
	data := delimited(t, sample())

	_, err := Read(bytes.NewReader(data[:len(data)-3]))
	assert.Error(t, err, "a dataset that ends inside a record")

	// A lone continuation byte: a length prefix that never ends.
	_, err = Read(bytes.NewReader([]byte{0x80}))
	assert.Error(t, err)
}

func TestReadEmpty(t *testing.T) {
	got, err := Read(bytes.NewReader(nil))
	require.NoError(t, err)
	assert.Empty(t, got)
}

// BenchmarkWrite writes a 100,000-record inventory: 1,000 entities, 98,000
// fields, 500 store references and 500 flows.
func BenchmarkWrite(b *testing.B) {
	recs := make([]*Record, 0, 100_000)
	for i := range 1_000 {
		recs = append(recs, entity(fmt.Sprintf("models/m%d.go", i), fmt.Sprintf("Entity%d", i)))
	}
	for i := range 98_000 {
		recs = append(recs, field(fmt.Sprintf("models/m%d.go", i%1_000), fmt.Sprintf("Entity%d", i%1_000), fmt.Sprintf("field_%d", i)))
	}
	for i := range 500 {
		recs = append(recs, storeRef("infra/main.tf", uint32(i+1), StoreRefKind_STORE_REF_KIND_DECLARES, fmt.Sprintf("bucket-%d", i)))
		recs = append(recs, flow(fmt.Sprintf("api/h%d.go", i), uint32(i+1), "go-pii-to-log"))
	}
	b.ReportAllocs()
	for b.Loop() {
		Sort(recs)
		if _, err := Write(io.Discard, recs); err != nil {
			b.Fatal(err)
		}
	}
}

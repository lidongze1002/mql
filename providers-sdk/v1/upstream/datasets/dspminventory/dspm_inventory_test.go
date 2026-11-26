// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package dspminventory

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// valueBearing matches field names that suggest the field holds a data
// value, a sample, a credential or a hash of one. The records carry names
// and classes only.
var valueBearing = regexp.MustCompile(`(?i)value|sample|secret|password|passwd|token|credential|hash|key`)

// allowValueBearing lists reviewed exceptions, by full field name, each with
// the reason it carries no value. It starts empty.
var allowValueBearing = map[protoreflect.FullName]string{}

// TestDatasetRecordsCarryNoValues fails when a field whose name suggests a
// value is added to any record message without a reviewed allow entry.
func TestDatasetRecordsCarryNoValues(t *testing.T) {
	checked := 0
	var walk func(protoreflect.MessageDescriptors)
	walk = func(msgs protoreflect.MessageDescriptors) {
		for i := range msgs.Len() {
			m := msgs.Get(i)
			for j := range m.Fields().Len() {
				f := m.Fields().Get(j)
				checked++
				if !valueBearing.MatchString(string(f.Name())) {
					continue
				}
				if _, ok := allowValueBearing[f.FullName()]; ok {
					continue
				}
				t.Errorf("%s looks like it carries a value; the dataset carries names and classes only. "+
					"Rename it, or add a reviewed entry to allowValueBearing that says why it holds no value.",
					f.FullName())
			}
			walk(m.Messages())
		}
	}
	walk(File_dspm_inventory_proto.Messages())
	require.Greater(t, checked, 30, "walked almost no fields; the descriptor walk is broken")
}

// TestDatasetRecordFieldNumbers pins the wire numbers of the record oneof and
// of the fields a consumer joins on. The dataset is versioned by package: a
// renumber is a new package (v2), never an edit.
func TestDatasetRecordFieldNumbers(t *testing.T) {
	num := func(m protoreflect.ProtoMessage, name protoreflect.Name) protoreflect.FieldNumber {
		f := m.ProtoReflect().Descriptor().Fields().ByName(name)
		require.NotNil(t, f, "field %s", name)
		return f.Number()
	}
	assert.Equal(t, protoreflect.FullName("mondoo.datasets.dspm_inventory.v1"), File_dspm_inventory_proto.Package())
	assert.EqualValues(t, 1, num(&Record{}, "entity"))
	assert.EqualValues(t, 2, num(&Record{}, "field"))
	assert.EqualValues(t, 3, num(&Record{}, "store_ref"))
	assert.EqualValues(t, 4, num(&Record{}, "flow"))
	assert.EqualValues(t, 4, num(&Entity{}, "table"))
	assert.EqualValues(t, 4, num(&Field{}, "column"))
	assert.EqualValues(t, 2, num(&StoreRef{}, "identifier"))
	assert.EqualValues(t, 9, num(&StoreRef{}, "root_module_dir"))
	assert.EqualValues(t, 14, num(&StoreRef{}, "unresolved_reason"))
	assert.EqualValues(t, 2, num(&Flow{}, "finding_fingerprint"))
}

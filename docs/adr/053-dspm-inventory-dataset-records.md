# ADR 053: Record schema of the data-inventory dataset

## Status

Proposed. Implemented in `providers-sdk/v1/upstream/datasets/dspminventory`.

## Context

A code scanner can produce an inventory of the data a repository's code
touches: the entities it declares (structs, ORM models, schemas), their
sensitive fields and the table columns those map to, the data stores the
repository declares in infrastructure as code or connects to through a URL
in configuration, and the flows of sensitive fields into sinks such as logs.
That inventory is what lets a platform join a code finding to a column a
data-store scan classified.

The inventory is uploaded as a dataset. A dataset upload carries records of a
versioned, public schema, so the platform can validate an upload without
depending on one producer's internal types, and so another producer can write
the same records. No schema exists for this inventory.

The schema must not become a channel for the data it describes. The producer
reads configuration that holds connection strings with credentials; the
records must have no place to put them.

## Decision

### 1. One proto file, one package per dataset, one directory for all datasets

The schema is `providers-sdk/v1/upstream/datasets/dspminventory/dspm_inventory.proto`,
proto package `mondoo.datasets.dspm_inventory.v1`, Go package
`go.mondoo.com/mql/providers-sdk/v1/upstream/datasets/dspminventory`.

Every dataset record schema lives under `upstream/datasets/`, one subdirectory
per dataset. Each dataset gets its own Go package because every dataset has a
top-level `Record` type; in one Go package they would collide.

The version is in the package name. A breaking change is a new package
(`v2`), never an edited message. Adding a field or a record kind is additive
and stays in `v1`.

### 2. One `Record` with a `oneof`

| Message | Fields (number, type) |
|---|---|
| `Record` | `oneof record { Entity entity = 1; Field field = 2; StoreRef store_ref = 3; Flow flow = 4; }` |
| `Entity` | `name = 1`, `language = 2`, `file = 3`, `table = 4` (strings), `table_source = 5` `TableSource`, `schema = 6`, `subject = 7` (strings), `line = 8` uint32 |
| `Field` | `entity = 1`, `entity_file = 2`, `name = 3`, `column = 4`, `category = 5`, `confidence = 6`, `file = 7` (strings), `line = 8` uint32 |
| `StoreRef` | `kind = 1` `StoreRefKind`, `identifier = 2`, `scheme = 3`, `host = 4` (strings), `port = 5` uint32, `database = 6`, `resource_address = 7`, `resource_type = 8`, `root_module_dir = 9` (strings), `resolved = 10` bool, `resolution = 11` `Resolution`, `file = 12` string, `line = 13` uint32, `unresolved_reason = 14` `UnresolvedReason` |
| `Flow` | `rule_id = 1`, `finding_fingerprint = 2`, `field = 3`, `entity = 4`, `category = 5`, `sink = 6`, `file = 7` (strings), `line = 8` uint32 |

Enums:

- `TableSource`: `MAPPING` (the ORM's own metadata), `DDL` (a `CREATE TABLE`),
  `CONVENTION` (a framework default that is exact without anything outside the
  file).
- `StoreRefKind`: `DECLARES` (infrastructure as code), `CONNECTS_TO` (a
  connection URL in configuration).
- `Resolution`: `LITERAL`, `TFVARS`, `FIELDS` (composed from separate adapter,
  host, port and database settings), `PLACEHOLDER_DEFAULT` (the default of a
  `${NAME:default}` placeholder, which the deployed value may override).
- `UnresolvedReason`: `OMITTED`, `EXPRESSION`, `INTRINSIC`, `ERB`.

These four are enums because each is a closed set the producer computes; an
unknown value is a producer bug the platform should see. Category, confidence,
subject and sink stay strings, because their sets grow with the classifier,
and a new value must not need a schema change.

### 3. Names and classes only

No message has a field for a data value, a sample, a configuration value
other than the normalized store identifier, a credential, or a hash of any of
them. The producer reduces a connection URL before it reaches `StoreRef`:
user information, every host after the first, the query and the fragment are
removed.

`TestDatasetRecordsCarryNoValues` walks every field of every message and
fails on a name matching
`value|sample|secret|password|passwd|token|credential|hash|key` that has no
reviewed entry in its allow list. The allow list starts empty.

### 4. Framing, order, digest and limits

- A dataset is a sequence of records, each prefixed with its length as a
  uvarint: the protobuf-delimited form that `protodelim` reads.
- `Sort` orders records into the canonical order: entities by (file, name),
  fields by (entity file, entity, name), store references by (file, line,
  kind, identifier), flows by (file, line, rule id). It is stable.
- `Write` returns the lowercase hex SHA-256 of the bytes it wrote, the
  upload's content digest.
- `Read` refuses a record whose length prefix is over 1 MiB before reading it,
  and a dataset with more than 10,000 entities, 100,000 fields, 1,000 store
  references or 100,000 flows. `Write` refuses the same, so a producer cannot
  build an upload the reader refuses.

### 5. The generate wiring covers nested packages

`TestEveryProtoPackageIsWiredIntoTheMakefile` read only the direct children
of `upstream/`, so a dataset package under `datasets/` would have been
deleted by `make clean/proto` and never regenerated. The test now walks the
whole tree, and `shared/generate` calls
`go generate ./providers-sdk/v1/upstream/datasets/dspminventory`.

## Security implications

- **Threat model:** the dataset is producer input to the platform. A producer
  could put a value into a free-text field such as a file path or an entity
  name; the schema cannot prevent that, and the platform treats every field as
  untrusted input. What the schema prevents is a field whose purpose is a
  value, and the field-name test keeps a later edit from adding one silently.
- **Data handling:** the store identifier is the only configuration value, and
  the producer normalizes it with credentials and query parameters stripped.
- **Authentication and authorization:** unchanged. The SDK adds no RPC; the
  upload is authenticated and authorized by the platform as today.
- **Supply chain:** none added. The schema uses the protobuf toolchain already
  pinned under `scripts/protoc`.
- **Resource exhaustion:** `Read` bounds the size of one record before
  allocating it and the count of each record kind.

## Performance implications

- Measured: `BenchmarkWrite`, `Sort` plus `Write` of 100,000 records (1,000
  entities, 98,000 fields, 500 store references, 500 flows), about 63 ms and
  6.4 MB allocated per run on 4 vCPU (2026-11-26).
- Estimate, not measured: records are 60 to 200 bytes each, so a repository
  with 500 entities, 5,000 fields, 50 store references and 200 flows writes
  about 1 MB before compression.
- No effect on any existing path: the package is new and nothing in mql reads
  it.

## Consequences

### Positive

- The data inventory has a public, versioned schema that any producer can
  write and the platform can validate.
- The record has no field that can hold a credential or a data value, and a
  test keeps it that way.

### Negative

- Another public contract to version and document.
- The four enums need a schema change for a new value. That is deliberate,
  and the cost is a small additive change per new value.

## Alternatives considered

### Keep the schema private to the producer

Rejected: the dataset upload refuses an unknown schema, and a private schema
would make the platform depend on one producer's internal types.

### All dataset schemas in one Go package

Rejected: each dataset has a top-level `Record`, and several datasets in one
Go package would collide on it, or force every message to carry the dataset's
name as a prefix.

### Strings instead of enums for the closed sets

Rejected: a producer and the platform would drift on spelling without either
noticing, and the field-name test cannot catch a value mismatch.

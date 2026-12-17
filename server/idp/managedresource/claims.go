// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package managedresource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/croessner/nauthilus/v4/server/managedstore"
)

// claimSchemaVersion is the schema version of a claim record.
const claimSchemaVersion = 1

// ClaimSpec is what the spec of a kind adds when its records claim names that must have one owner among all
// resources of a tenant, such as the resource indicators of a resource server. A write stores the claims of
// its record as claim records in the transaction of the record, so two writers never both hold a name.
type ClaimSpec[R any] interface {
	// ClaimKind returns the kind segment of the claim records, such as "oidc/resource-claims".
	ClaimKind() string
	// Claims returns the names a record claims, in the order of its settings. A tombstone claims none.
	Claims(resource *R) []string
	// ClaimField names the field of a finding about the claim at a position.
	ClaimField(position int) string
}

// ClaimRules is what the rules of a kind with claims add: whether the configuration file holds a name. The file
// wins, so a write refuses such a name.
type ClaimRules interface {
	FileClaims(name string) bool
}

// Claim is the stored value of a claim record: the name and the identifier of the resource that holds it.
type Claim struct {
	Name  string `json:"name"`
	Owner string `json:"owner"`
}

// ClaimKey returns the key of the claim record of a name. The identifier is the SHA-256 digest of the name, so
// that any name fits a record key.
func ClaimKey(tenant, kind, name string) managedstore.Key {
	sum := sha256.Sum256([]byte(name))

	return managedstore.Key{Tenant: tenant, Kind: kind, ID: hex.EncodeToString(sum[:])}
}

// encodeClaim returns the stored value of a claim.
func encodeClaim(claim Claim) ([]byte, error) {
	raw, err := json.Marshal(claim)
	if err != nil {
		return nil, err
	}

	return json.Marshal(managedstore.Envelope{SchemaVersion: claimSchemaVersion, Resource: raw})
}

// decodeClaim reads a stored claim the way the index does, and says what the value is to this instance: a claim,
// a claim of a newer schema, or no claim at all.
func decodeClaim(key managedstore.Key, value []byte) (Claim, storedState) {
	envelope, err := managedstore.OpenEnvelope(value, claimSchemaVersion)
	if errors.Is(err, managedstore.ErrNewerSchema) {
		return Claim{}, stateNewer
	}

	if err != nil {
		return Claim{}, stateUnreadable
	}

	claim, err := ClaimKind{path: key.Kind}.decode(key, envelope.Resource)
	if err != nil {
		return Claim{}, stateUnreadable
	}

	return claim, stateRecord
}

// ClaimKind is the store kind of the claim records of one resource kind. An instance registers it beside the
// resource kind, so that its copy of the store holds the claims and reports none of them as unknown.
type ClaimKind struct {
	path string
}

var _ managedstore.Kind = ClaimKind{}

// NewClaimKind returns the store kind of claim records under a kind segment.
func NewClaimKind(path string) ClaimKind {
	return ClaimKind{path: path}
}

// Path returns the kind segment of the claim records.
func (k ClaimKind) Path() string {
	return k.path
}

// SchemaVersion returns the newest schema version of a claim record.
func (k ClaimKind) SchemaVersion() int {
	return claimSchemaVersion
}

// Decode checks one claim record and returns its *Claim. The identifier has to be the digest of the name, and the
// owner a valid identifier of a managed resource.
func (k ClaimKind) Decode(key managedstore.Key, _ int, raw json.RawMessage) (any, error) {
	claim, err := k.decode(key, raw)
	if err != nil {
		return nil, err
	}

	return &claim, nil
}

// decode reads and checks the claim of a record.
func (k ClaimKind) decode(key managedstore.Key, raw json.RawMessage) (Claim, error) {
	var claim Claim

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&claim); err != nil {
		return Claim{}, errors.New("malformed claim")
	}

	switch {
	case claim.Name == "":
		return Claim{}, errors.New("claim names no name")
	case ClaimKey(key.Tenant, k.path, claim.Name) != key:
		return Claim{}, errors.New("claim is not stored under the digest of its name")
	case !managedstore.ValidIdentifier(claim.Owner):
		return Claim{}, errors.New("claim names no valid owner")
	}

	return claim, nil
}

// ClaimOwner returns the identifier of the resource that holds a name in the copy of the store of a tenant.
func ClaimOwner(index *managedstore.Index, tenant, kind, name string) (string, bool) {
	if index == nil {
		return "", false
	}

	stored, found := index.Lookup(ClaimKey(tenant, kind, name))
	if !found {
		return "", false
	}

	claim, ok := stored.Resource.(*Claim)
	if !ok || claim.Name != name {
		return "", false
	}

	return claim.Owner, true
}

// claimWrite moves the claims of one record from the record before a write to the record the write stores.
type claimWrite[R, T any] struct {
	service    *Service[R, T]
	spec       ClaimSpec[R]
	rules      Rules[R, T]
	repository managedstore.Repository
	id         string
}

// claimLinks returns the linked records that move the claims of a record from previous to next, nil for either
// meaning none, or the problem of a name the file or another resource holds. A kind without claims links
// nothing.
func (s *Service[R, T]) claimLinks(
	ctx context.Context, rules Rules[R, T], repository managedstore.Repository, id string, next, previous *R,
) ([]managedstore.Linked, error) {
	spec, ok := s.spec.(ClaimSpec[R])
	if !ok {
		return nil, nil
	}

	write := claimWrite[R, T]{service: s, spec: spec, rules: rules, repository: repository, id: id}

	return write.links(ctx, write.names(next), write.names(previous))
}

// names returns the names a record claims; nil and a tombstone claim none.
func (w claimWrite[R, T]) names(resource *R) []string {
	if resource == nil || w.service.spec.Lifecycle(resource).IsTombstone() {
		return nil
	}

	return w.spec.Claims(resource)
}

// links returns the linked records of every wanted name and of every held name the record gives up.
func (w claimWrite[R, T]) links(ctx context.Context, wanted, held []string) ([]managedstore.Linked, error) {
	var (
		links     []managedstore.Linked
		conflicts []FieldError
	)

	for position, name := range wanted {
		acquired, free, err := w.acquire(ctx, name)
		if err != nil {
			return nil, err
		}

		if !free {
			conflicts = append(conflicts, FieldError{Field: w.spec.ClaimField(position), Detail: "is held by another owner"})

			continue
		}

		links = appendLinks(links, acquired...)
	}

	if len(conflicts) > 0 {
		return nil, &Problem{Kind: ProblemClaimed, Fields: conflicts}
	}

	for _, name := range held {
		if slices.Contains(wanted, name) {
			continue
		}

		released, err := w.release(ctx, name)
		if err != nil {
			return nil, err
		}

		links = appendLinks(links, released...)
	}

	return links, nil
}

// acquire returns the linked records that give the record a name, and false when the file or another live
// resource holds it, or when a claim of a newer schema does. A claim whose owner no longer claims the name, or no
// longer exists, is taken over; the write then also holds that owner at the revision it read, so that the owner
// cannot claim the name again meanwhile.
func (w claimWrite[R, T]) acquire(ctx context.Context, name string) ([]managedstore.Linked, bool, error) {
	if claimRules, ok := w.rules.(ClaimRules); ok && claimRules.FileClaims(name) {
		return nil, false, nil
	}

	key := ClaimKey(w.rules.Tenant(), w.spec.ClaimKind(), name)

	value, err := encodeClaim(Claim{Name: name, Owner: w.id})
	if err != nil {
		return nil, false, fmt.Errorf("encode claim: %w", err)
	}

	stored, err := w.repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) {
		return []managedstore.Linked{{Key: key, Value: value, Action: managedstore.LinkedPut}}, true, nil
	}

	if err != nil {
		return nil, false, w.service.storeProblem(err)
	}

	claim, state := decodeClaim(key, stored.Value)

	switch {
	case state == stateNewer:
		// A newer instance wrote the claim; this one cannot tell whether its owner still holds the name.
		return nil, false, nil
	case state == stateRecord && claim.Owner == w.id:
		return []managedstore.Linked{{Key: key, Revision: stored.Revision, Action: managedstore.LinkedHold}}, true, nil
	}

	taken := managedstore.Linked{Key: key, Value: value, Revision: stored.Revision, Action: managedstore.LinkedPut}

	// A value that is no claim at all names no owner. It is taken over only while no other live resource of the
	// copy claims the name, so that a damaged claim never hands the name of a live owner to another.
	if state == stateUnreadable {
		if w.claimedElsewhere(name) {
			return nil, false, nil
		}

		return []managedstore.Linked{taken}, true, nil
	}

	owner, holds, err := w.ownerHolds(ctx, claim)
	if err != nil || holds {
		return nil, false, err
	}

	return []managedstore.Linked{taken, owner}, true, nil
}

// claimedElsewhere reports whether a live resource of the copy other than the writer claims a name.
func (w claimWrite[R, T]) claimedElsewhere(name string) bool {
	claimed := false

	w.service.TenantSource(w.rules.Tenant()).Each(func(id string, _ int64, entry *Entry[R, T]) {
		if id != w.id && !entry.IsTombstone() && slices.Contains(w.spec.Claims(&entry.Resource), name) {
			claimed = true
		}
	})

	return claimed
}

// ownerHolds reads the owner a claim names and reports whether it still claims the name. It also returns the
// link that holds the owner at the revision read, for a write that takes the claim over. A record this instance
// cannot read, or of a newer schema, keeps the name: the write cannot tell what it claims.
func (w claimWrite[R, T]) ownerHolds(ctx context.Context, claim Claim) (managedstore.Linked, bool, error) {
	key := w.service.Key(w.rules.Tenant(), claim.Owner)

	stored, err := w.repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) {
		return managedstore.Linked{Key: key, Action: managedstore.LinkedHold}, false, nil
	}

	if err != nil {
		return managedstore.Linked{}, false, w.service.storeProblem(err)
	}

	owner, state := w.service.decodeStored(stored.Value)
	if state != stateRecord {
		return managedstore.Linked{}, true, nil
	}

	held := managedstore.Linked{Key: key, Revision: stored.Revision, Action: managedstore.LinkedHold}

	return held, slices.Contains(w.names(owner), claim.Name), nil
}

// release returns the linked record that removes the claim of a name the record gives up, if the record holds it.
func (w claimWrite[R, T]) release(ctx context.Context, name string) ([]managedstore.Linked, error) {
	key := ClaimKey(w.rules.Tenant(), w.spec.ClaimKind(), name)

	stored, err := w.repository.Get(ctx, key)
	if errors.Is(err, managedstore.ErrNotFound) {
		return nil, nil
	}

	if err != nil {
		return nil, w.service.storeProblem(err)
	}

	if claim, state := decodeClaim(key, stored.Value); state != stateRecord || claim.Owner != w.id {
		return nil, nil
	}

	return []managedstore.Linked{{Key: key, Revision: stored.Revision, Action: managedstore.LinkedRemove}}, nil
}

// appendLinks adds links and keeps the first link of every key: two names may lead to the same owner.
func appendLinks(links []managedstore.Linked, more ...managedstore.Linked) []managedstore.Linked {
	for _, link := range more {
		if !slices.ContainsFunc(links, func(other managedstore.Linked) bool { return other.Key == link.Key }) {
			links = append(links, link)
		}
	}

	return links
}

// claimPreview answers for a dry run of an import who holds the names its resources claim, and follows the names
// the resources before in the document claimed or gave up, in the order the run would write them. With a store it
// reads the claims as the write does, so that it answers as the import would; without one it reads the copy of
// this instance, which holds no claim of a newer schema and no claim of an owner it cannot read.
type claimPreview[R, T any] struct {
	write  claimWrite[R, T]
	source *Source[R, T]
	// planned holds the names the run claimed, by name; an empty owner is a name the run gave up.
	planned map[string]string
}

// newClaimPreview returns the preview of the claims of an import run, or nil for a kind without claims.
func newClaimPreview[R, T any](
	service *Service[R, T], rules Rules[R, T], repository managedstore.Repository, source *Source[R, T],
) *claimPreview[R, T] {
	spec, ok := service.spec.(ClaimSpec[R])
	if !ok {
		return nil
	}

	write := claimWrite[R, T]{service: service, spec: spec, rules: rules, repository: repository}

	return &claimPreview[R, T]{write: write, source: source, planned: map[string]string{}}
}

// check reports the names of a resource that the file or another resource holds, as a claimed problem, or plans
// the claims of the resource when it may have them. previous is the live resource the write replaces, if any.
func (p *claimPreview[R, T]) check(ctx context.Context, id string, resource, previous *R) error {
	if p == nil {
		return nil
	}

	write := p.write
	write.id = id
	wanted := write.names(resource)

	var conflicts []FieldError

	for position, name := range wanted {
		free, err := p.free(ctx, write, name)
		if err != nil {
			return err
		}

		if !free {
			conflicts = append(conflicts, FieldError{Field: write.spec.ClaimField(position), Detail: "is held by another owner"})
		}
	}

	if len(conflicts) > 0 {
		return &Problem{Kind: ProblemClaimed, Fields: conflicts}
	}

	for _, name := range write.names(previous) {
		if slices.Contains(wanted, name) {
			continue
		}

		held, err := p.held(ctx, write, name)
		if err != nil {
			return err
		}

		if held {
			p.planned[name] = ""
		}
	}

	for _, name := range wanted {
		p.planned[name] = id
	}

	return nil
}

// free reports whether the writer may claim a name: as the run left it, or else as the store or the copy holds it.
func (p *claimPreview[R, T]) free(ctx context.Context, write claimWrite[R, T], name string) (bool, error) {
	if claimRules, ok := write.rules.(ClaimRules); ok && claimRules.FileClaims(name) {
		return false, nil
	}

	if owner, planned := p.planned[name]; planned {
		return owner == "" || owner == write.id, nil
	}

	if write.repository != nil {
		_, free, err := write.acquire(ctx, name)

		return free, err
	}

	owner := p.copyOwner(name)

	return owner == "" || owner == write.id, nil
}

// held reports whether the writer holds the claim of a name, so that dropping the name gives it up.
func (p *claimPreview[R, T]) held(ctx context.Context, write claimWrite[R, T], name string) (bool, error) {
	if owner, planned := p.planned[name]; planned {
		return owner == write.id, nil
	}

	if write.repository != nil {
		released, err := write.release(ctx, name)

		return len(released) > 0, err
	}

	return p.copyOwner(name) == write.id, nil
}

// copyOwner returns the live resource of the copy whose claim names a name and that still claims it, or "".
func (p *claimPreview[R, T]) copyOwner(name string) string {
	owner, found := ClaimOwner(p.source.Index(), p.write.rules.Tenant(), p.write.spec.ClaimKind(), name)
	if !found {
		return ""
	}

	entry, live := p.source.Lookup(owner)
	if !live || entry.IsTombstone() || !slices.Contains(p.write.spec.Claims(&entry.Resource), name) {
		return ""
	}

	return owner
}

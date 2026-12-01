// Copyright (c) 2026 polymorfa
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"container/list"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"

	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/types"
)

// Sender-key distribution tracking.
//
// Without tracking, every group message encrypts the sender key distribution
// message (SKDM) to every device of every participant (one pkmsg/msg per
// device), which loads and rewrites every participant session on every send.
// WhatsApp Web only sends the SKDM to devices that have not received the
// current sender key yet, and every other device only gets the skmsg.
//
// The tracker remembers, per group and sender-key version, which devices
// were sent the SKDM in a message the server acknowledged. It is in memory
// only: after a restart the first message to a group distributes the key to
// every device again, exactly like the untracked behaviour.
//
// A device that is missing the key anyway (reinstall, new companion, lost
// state) cannot decrypt the skmsg and sends a retry receipt; the retry path
// already re-sends the message with the SKDM, and the device is forgotten so
// the next message includes the SKDM again. Identity changes forget all
// devices of that user.
//
// Enable with Client.TrackSenderKeyDistribution.

// skdmTrackerMaxDevices bounds the total number of remembered devices
// across all groups; the least recently sent-to groups are dropped first.
const skdmTrackerMaxDevices = 1 << 20

type skdmGroupState struct {
	group   types.JID
	keyID   string
	devices map[types.JID]struct{}
	elem    *list.Element
}

type skdmTracker struct {
	mu         sync.Mutex
	groups     map[types.JID]*skdmGroupState
	lru        *list.List // front = most recently used group
	total      int
	maxDevices int
}

func newSKDMTracker(maxDevices int) *skdmTracker {
	return &skdmTracker{
		groups:     make(map[types.JID]*skdmGroupState),
		lru:        list.New(),
		maxDevices: max(maxDevices, 1),
	}
}

// needing returns the devices that have not been sent the SKDM for keyID.
// The result keeps the order of devices.
func (t *skdmTracker) needing(group types.JID, keyID string, devices []types.JID) []types.JID {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.groups[group]
	if !ok || st.keyID != keyID {
		return devices
	}
	t.lru.MoveToFront(st.elem)
	out := make([]types.JID, 0, len(devices))
	for _, d := range devices {
		if _, has := st.devices[d]; !has {
			out = append(out, d)
		}
	}
	return out
}

// markSent records that devices received the SKDM for keyID in an
// acknowledged message.
func (t *skdmTracker) markSent(group types.JID, keyID string, devices []types.JID) {
	if len(devices) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.groups[group]
	if ok && st.keyID != keyID {
		// Our sender key changed: what was distributed before is stale.
		t.total -= len(st.devices)
		st.devices = make(map[types.JID]struct{}, len(devices))
		st.keyID = keyID
	}
	if !ok {
		st = &skdmGroupState{group: group, keyID: keyID, devices: make(map[types.JID]struct{}, len(devices))}
		st.elem = t.lru.PushFront(st)
		t.groups[group] = st
	} else {
		t.lru.MoveToFront(st.elem)
	}
	for _, d := range devices {
		if _, has := st.devices[d]; !has {
			st.devices[d] = struct{}{}
			t.total++
		}
	}
	for t.total > t.maxDevices && t.lru.Len() > 1 {
		t.removeLocked(t.lru.Back().Value.(*skdmGroupState))
	}
}

func (t *skdmTracker) removeLocked(st *skdmGroupState) {
	t.lru.Remove(st.elem)
	delete(t.groups, st.group)
	t.total -= len(st.devices)
}

// forgetDevice makes the next message to group include the SKDM for device.
func (t *skdmTracker) forgetDevice(group, device types.JID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.groups[group]; ok {
		if _, has := st.devices[device]; has {
			delete(st.devices, device)
			t.total--
		}
	}
}

// forgetUser forgets every device of a Signal user (e.g. "6281234",
// "6281234_128" or "<lid>_1") in every group, after an identity change.
func (t *skdmTracker) forgetUser(user string) {
	// Signal users carry an agent suffix ("<user>_1", "<user>_128") or a
	// legacy ".<agent>"; device JIDs only have the bare user.
	if i := strings.IndexAny(user, "._"); i >= 0 {
		user = user[:i]
	}
	if user == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, st := range t.groups {
		for d := range st.devices {
			if d.User == user {
				delete(st.devices, d)
				t.total--
			}
		}
	}
}

// forgetGroup drops everything known about group.
func (t *skdmTracker) forgetGroup(group types.JID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.groups[group]; ok {
		t.removeLocked(st)
	}
}

func (cli *Client) getSKDMTracker() *skdmTracker {
	if cli == nil || !cli.TrackSenderKeyDistribution {
		return nil
	}
	cli.skdmTrackerOnce.Do(func() {
		cli.skdmTracker = newSKDMTracker(skdmTrackerMaxDevices)
	})
	return cli.skdmTracker
}

// participantNodeJIDs returns the device JIDs of the <to> children of a
// <participants> node, i.e. the devices that actually got an encrypted SKDM.
func participantNodeJIDs(participants waBinary.Node) []types.JID {
	children := participants.GetChildren()
	out := make([]types.JID, 0, len(children))
	for _, child := range children {
		if child.Tag != "to" {
			continue
		}
		if jid, ok := child.Attrs["jid"].(types.JID); ok {
			out = append(out, jid)
		}
	}
	return out
}

// skdmKeyID identifies one version of our sender key for a group: the key ID
// plus the signing public key. A new sender key (rotation) gets a new ID.
func skdmKeyID(keyID uint32, signingKey []byte) string {
	return strconv.FormatUint(uint64(keyID), 10) + ":" + hex.EncodeToString(signingKey)
}

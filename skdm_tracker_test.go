// Copyright (c) 2026 polymorfa
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"slices"
	"testing"

	waBinary "github.com/polymorfa/hypermeow/binary"
	"github.com/polymorfa/hypermeow/types"
)

func dev(user string, d uint16) types.JID {
	return types.JID{User: user, Server: types.HiddenUserServer, Device: d}
}

func TestSKDMTrackerOnlyNewDevicesNeedKey(t *testing.T) {
	tr := newSKDMTracker(100)
	g := types.JID{User: "120363", Server: types.GroupServer}
	all := []types.JID{dev("1", 0), dev("1", 2), dev("2", 0)}

	if got := tr.needing(g, "k1", all); !slices.Equal(got, all) {
		t.Fatal("unknown group: every device needs the key")
	}
	tr.markSent(g, "k1", all)
	if got := tr.needing(g, "k1", all); len(got) != 0 {
		t.Fatalf("all devices have the key, got %v", got)
	}
	withNew := append(slices.Clone(all), dev("3", 0))
	if got := tr.needing(g, "k1", withNew); !slices.Equal(got, []types.JID{dev("3", 0)}) {
		t.Fatalf("only the new device needs the key, got %v", got)
	}
}

func TestSKDMTrackerKeyRotationResets(t *testing.T) {
	tr := newSKDMTracker(100)
	g := types.JID{User: "g", Server: types.GroupServer}
	all := []types.JID{dev("1", 0), dev("2", 0)}
	tr.markSent(g, "k1", all)
	if got := tr.needing(g, "k2", all); !slices.Equal(got, all) {
		t.Fatal("a new sender key must be distributed to everyone")
	}
	tr.markSent(g, "k2", all[:1])
	if got := tr.needing(g, "k2", all); !slices.Equal(got, all[1:]) {
		t.Fatalf("after rotation only k2 deliveries count, got %v", got)
	}
	if tr.total != 1 {
		t.Fatalf("total %d after rotation, want 1", tr.total)
	}
}

func TestSKDMTrackerForgetDeviceAndUser(t *testing.T) {
	tr := newSKDMTracker(100)
	g1 := types.JID{User: "g1", Server: types.GroupServer}
	g2 := types.JID{User: "g2", Server: types.GroupServer}
	all := []types.JID{dev("111", 0), dev("111", 5), dev("222", 0)}
	tr.markSent(g1, "k", all)
	tr.markSent(g2, "k", all)

	tr.forgetDevice(g1, dev("222", 0)) // retry receipt in g1
	if got := tr.needing(g1, "k", all); !slices.Equal(got, []types.JID{dev("222", 0)}) {
		t.Fatalf("retry should re-send to that device only, got %v", got)
	}
	if got := tr.needing(g2, "k", all); len(got) != 0 {
		t.Fatal("a retry in one group must not affect another")
	}

	tr.forgetUser("111_1") // identity change, LID signal user with agent suffix
	want := []types.JID{dev("111", 0), dev("111", 5)}
	if got := tr.needing(g2, "k", all); !slices.Equal(got, want) {
		t.Fatalf("identity change should forget every device of the user, got %v", got)
	}
}

func TestSKDMTrackerBoundsMemory(t *testing.T) {
	tr := newSKDMTracker(4)
	a := types.JID{User: "a", Server: types.GroupServer}
	b := types.JID{User: "b", Server: types.GroupServer}
	tr.markSent(a, "k", []types.JID{dev("1", 0), dev("2", 0), dev("3", 0)})
	tr.markSent(b, "k", []types.JID{dev("4", 0), dev("5", 0)})
	if _, ok := tr.groups[a]; ok {
		t.Fatal("least recently used group should be dropped when over the limit")
	}
	if tr.total != 2 {
		t.Fatalf("total %d, want 2", tr.total)
	}
}

func TestParticipantNodeJIDs(t *testing.T) {
	n := waBinary.Node{Tag: "participants", Content: []waBinary.Node{
		{Tag: "to", Attrs: waBinary.Attrs{"jid": dev("1", 0)}},
		{Tag: "to", Attrs: waBinary.Attrs{"jid": dev("2", 3)}},
	}}
	if got := participantNodeJIDs(n); !slices.Equal(got, []types.JID{dev("1", 0), dev("2", 3)}) {
		t.Fatalf("got %v", got)
	}
	if got := participantNodeJIDs(waBinary.Node{Tag: "participants"}); len(got) != 0 {
		t.Fatal("empty participants node has no devices")
	}
}

func TestGetSKDMTrackerDisabledByDefault(t *testing.T) {
	cli := &Client{}
	if cli.getSKDMTracker() != nil {
		t.Fatal("tracking must be opt-in")
	}
	cli.TrackSenderKeyDistribution = true
	first := cli.getSKDMTracker()
	if first == nil || cli.getSKDMTracker() != first {
		t.Fatal("enabled client should have one tracker")
	}
}

func TestSKDMKeyIDDistinguishesKeys(t *testing.T) {
	if skdmKeyID(1, []byte{1}) == skdmKeyID(1, []byte{2}) || skdmKeyID(1, []byte{1}) == skdmKeyID(2, []byte{1}) {
		t.Fatal("key id must change with id or signing key")
	}
}

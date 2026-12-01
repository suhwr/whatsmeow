// Copyright (c) 2026 polymorfa
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"
	"testing"

	"github.com/polymorfa/libsignal-protocol-go/session"
	"google.golang.org/protobuf/proto"

	"github.com/polymorfa/hypermeow/proto/waE2E"
	"github.com/polymorfa/hypermeow/types"
	waLog "github.com/polymorfa/hypermeow/util/log"
)

// TestPrepareMessageNodeSKDMFilter checks that the SKDM filter only narrows
// the devices that get an encrypted copy, while the full device list (used
// for the participant hash) is unchanged.
func TestPrepareMessageNodeSKDMFilter(t *testing.T) {
	ownPN := types.JID{User: "15550000000", Device: 7, Server: types.DefaultUserServer}
	alice := types.NewJID("15551111111", types.DefaultUserServer)
	bob := types.NewJID("15552222222", types.DefaultUserServer)
	companion, _ := newSignalTestDevice(ownPN, &lidStub{})
	cli := NewClient(companion, waLog.Noop)
	ensureMap(&cli.userDevicesCache)[alice] = deviceCache{devices: []types.JID{alice}}
	ensureMap(&cli.userDevicesCache)[bob] = deviceCache{devices: []types.JID{bob}}
	for _, peer := range []types.JID{alice, bob} {
		peerDevice, _ := newSignalTestDevice(peer, &lidStub{})
		builder := session.NewBuilderFromSignal(companion, peer.SignalAddress(), pbSerializer)
		if err := builder.ProcessBundle(context.Background(), signalTestBundle(t, peerDevice, uint32(peer.Device))); err != nil {
			t.Fatal(err)
		}
	}

	group := types.NewJID("120363000000000001", types.GroupServer)
	message := &waE2E.Message{Conversation: proto.String("hi")}
	skdm := []byte("skdm-plaintext")

	tracker := newSKDMTracker(100)
	tracker.markSent(group, "k", []types.JID{alice})
	params := nodeExtraParams{skdmFilter: func(d []types.JID) []types.JID { return tracker.needing(group, "k", d) }}

	node, devices, err := cli.prepareMessageNode(context.Background(), group, "3EB0SKDM", message, []types.JID{alice, bob}, skdm, nil, &MessageDebugTimings{}, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 {
		t.Fatalf("all devices must still be returned for phash, got %v", devices)
	}
	got := participantNodeJIDs(node.GetChildByTag("participants"))
	if len(got) != 1 || got[0] != bob {
		t.Fatalf("only bob lacks the key, encrypted for %v", got)
	}

	tracker.markSent(group, "k", got)
	node, devices, err = cli.prepareMessageNode(context.Background(), group, "3EB0SKDM2", message, []types.JID{alice, bob}, skdm, nil, &MessageDebugTimings{}, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 || len(participantNodeJIDs(node.GetChildByTag("participants"))) != 0 {
		t.Fatal("when everyone has the key no device should get an encrypted SKDM")
	}
}

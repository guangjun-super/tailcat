package tailcat

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
)

func TestMeshThreeNodesDERP(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_NEVER_DIRECT_UDP", "true")
	region := integration.RunDERPAndSTUN(t, mkLogger(t, "relay"), "127.0.0.1").Regions[1]
	type receipt struct {
		k   key.NodePublic
		tag byte
	}
	var servers [3]*Server
	var rx [3]chan receipt
	var peers []MeshPeer
	for i := range servers {
		addr := netip.AddrFrom4([4]byte{10, 42, 0, byte(i + 1)})
		rx[i] = make(chan receipt, 16)
		s := &Server{Key: key.NewNode(), Region: region, PresharedKey: NewPresharedKey(), MeshAddress: addr, Logf: mkLogger(t, addr.String()), OnMeshPacket: func(k key.NodePublic, p []byte) {
			if len(p) == 29 {
				select {
				case rx[i] <- receipt{k, p[28]}:
				default:
				}
			}
		}}
		if err := s.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		servers[i] = s
		peers = append(peers, MeshPeer{Address: addr, Key: s.Key.Public(), DiscoKey: DiscoPublicForNode(s.Key).DiscoPublic, HomeDERP: region.RegionID, PresharedKey: s.PresharedKey})
	}
	for i, s := range servers {
		var others []MeshPeer
		for j, p := range peers {
			if i != j {
				others = append(others, p)
			}
		}
		if err := s.ReplaceMeshPeers(others); err != nil {
			t.Fatal(err)
		}
	}
	send := func(i, j int, tag byte) error {
		pkt := []byte{0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 10, 42, 0, byte(i + 1), 10, 42, 0, byte(j + 1), 0x2a, 0x01, 0x2a, 0x02, 0, 9, 0, 0, tag}
		var sum uint32
		for n := 0; n < 20; n += 2 {
			sum += uint32(binary.BigEndian.Uint16(pkt[n:]))
		}
		binary.BigEndian.PutUint16(pkt[10:], ^uint16((sum&0xffff)+(sum>>16)))
		return servers[i].SendMeshPacket(t.Context(), pkt)
	}
	// Allow several WireGuard retries when both ends initiate simultaneously.
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	seen := map[byte]bool{}
	for len(seen) < 4 {
		select {
		case <-ctx.Done():
			t.Fatalf("missing native DERP deliveries: seen %v", seen)
		case <-tick.C:
			for _, pair := range [][3]int{{0, 1, 1}, {0, 2, 2}, {1, 0, 3}, {2, 0, 4}} {
				if err := send(pair[0], pair[1], byte(pair[2])); err != nil {
					t.Fatal(err)
				}
			}
		case r := <-rx[0]:
			if !(r.tag == 3 && r.k == peers[1].Key || r.tag == 4 && r.k == peers[2].Key) {
				t.Fatal("wrong return peer")
			}
			seen[r.tag] = true
		case r := <-rx[1]:
			if r.tag != 1 || r.k != peers[0].Key {
				t.Fatal("cross-delivery to second node")
			}
			seen[r.tag] = true
		case r := <-rx[2]:
			if r.tag != 2 || r.k != peers[0].Key {
				t.Fatal("cross-delivery to third node")
			}
			seen[r.tag] = true
		}
	}
	// Change the local transport socket without refreshing any peer state.
	servers[0].lb.sys.MagicSock.Get().Rebind()
	recovered := false
	for !recovered {
		select {
		case <-ctx.Done():
			t.Fatal("no DERP delivery after rebind")
		case <-tick.C:
			if err := send(0, 1, 9); err != nil {
				t.Fatal(err)
			}
		case r := <-rx[1]:
			recovered = r.tag == 9 && r.k == peers[0].Key
		}
	}
	if err := servers[0].ReplaceMeshPeers(peers[1:2]); err != nil {
		t.Fatal(err)
	}
	if err := send(0, 2, 5); err == nil {
		t.Fatal("revoked peer still routable")
	}
}

func TestMeshPeerTable(t *testing.T) {
	a, b, c := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
	pa, pb, pc := NewPresharedKey(), NewPresharedKey(), NewPresharedKey()
	ip := netip.MustParseAddr
	peer := func(k key.NodePublic, addr string, psk PresharedKey) MeshPeer {
		return MeshPeer{Key: k, Address: ip(addr), DiscoKey: key.NewDisco().Public(), HomeDERP: 1, PresharedKey: psk}
	}
	bm, cm := peer(b, "10.0.0.2", pb), peer(c, "10.0.0.3", pc)
	table, err := newMeshTable(ip("10.0.0.1"), a, pa, []MeshPeer{bm, cm})
	if err != nil {
		t.Fatal(err)
	}
	if table.byIP[bm.Address] != b || table.byIP[cm.Address] != c {
		t.Fatal("wrong peer routing")
	}
	rev, err := newMeshTable(bm.Address, b, pb, []MeshPeer{peer(a, "10.0.0.1", pa)})
	if err != nil {
		t.Fatal(err)
	}
	if table.byKey[b].PresharedKey != rev.byKey[a].PresharedKey {
		t.Fatal("direction-dependent key")
	}
	duplicate := cm
	duplicate.Address = bm.Address
	if _, err := newMeshTable(ip("10.0.0.1"), a, pa, []MeshPeer{bm, duplicate}); err == nil {
		t.Fatal("duplicate address accepted")
	}
}

package tailcat

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
)

func TestMeshThreeNodesDERP(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_NEVER_DIRECT_UDP", "true")
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "relay1"), "127.0.0.1")
	other := integration.RunDERPAndSTUN(t, mkLogger(t, "relay2"), "127.0.0.1").Regions[1]
	other.RegionID, other.Nodes[0].RegionID, other.Nodes[0].Name = 2, 2, "t2"
	dm.Regions[2] = other
	catalog := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(dm) }))
	t.Cleanup(catalog.Close)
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
		home := tailcfg.DERPRegionID(1 + i%2)
		s := &Server{Key: key.NewNode(), RegionID: home, DERPMapURL: catalog.URL, PresharedKey: NewPresharedKey(), MeshAddress: addr, Logf: mkLogger(t, addr.String()), OnMeshPacket: func(k key.NodePublic, p []byte) {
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
		ci, err := ParseAddr(s.TailcatAddr())
		if err != nil || len(ci.Region) != 1 {
			t.Fatal("must advertise only own home")
		}
		id, err := s.MeshHomeDERP(ci.Region[0])
		if err != nil || id != home {
			t.Fatalf("advertised wrong home: %d %v", id, err)
		}
		peers = append(peers, MeshPeer{Address: addr, Key: s.Key.Public(), DiscoKey: DiscoPublicForNode(s.Key).DiscoPublic, HomeDERP: home, PresharedKey: s.PresharedKey})
	}
	for i, s := range servers {
		var others []MeshPeer
		for j, p := range peers {
			if i != j {
				ci, _ := ParseAddr(servers[j].TailcatAddr())
				id, err := s.MeshHomeDERP(ci.Region[0])
				if err != nil || id != p.HomeDERP {
					t.Fatalf("peer %d: resolved home %d: %v", j, id, err)
				}
				others = append(others, p)
			}
		}
		if err := s.ReplaceMeshPeers(others); err != nil {
			t.Fatal(err)
		}
	}
	makePacket := func(i, j int, tag byte) []byte {
		pkt := []byte{0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 10, 42, 0, byte(i + 1), 10, 42, 0, byte(j + 1), 0x2a, 0x01, 0x2a, 0x02, 0, 9, 0, 0, tag}
		var sum uint32
		for n := 0; n < 20; n += 2 {
			sum += uint32(binary.BigEndian.Uint16(pkt[n:]))
		}
		binary.BigEndian.PutUint16(pkt[10:], ^uint16((sum&0xffff)+(sum>>16)))
		return pkt
	}
	send := func(i, j int, tag byte) error {
		return servers[i].SendMeshPacket(t.Context(), makePacket(i, j, tag))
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
	// Mixed destinations share a single injection; each peer must receive its
	// packets in order even after the caller immediately reuses the buffers.
	batch := make([][]byte, MaxMeshBatchSize)
	for i := range batch {
		batch[i] = makePacket(0, 1+i%2, byte(20+i))
	}
	if err := servers[0].SendMeshPackets(ctx, batch); err != nil {
		t.Fatal(err)
	}
	for _, p := range batch {
		clear(p)
	}
	for i := range batch {
		for {
			select {
			case <-ctx.Done():
				t.Fatalf("missing batch packet %d", i)
			case r := <-rx[1+i%2]:
				if r.tag < 20 {
					continue
				}
				if r.tag != byte(20+i) || r.k != peers[0].Key {
					t.Fatalf("batch packet %d: %+v", i, r)
				}
			}
			break
		}
	}
	// Expiry must leave the existing peer and its historical counters intact.
	s := servers[0]
	peerKey := peers[1].Key
	prior := s.Status().Peer[peerKey]
	if prior == nil || prior.LastHandshake.IsZero() {
		t.Fatal("missing initial handshake")
	}
	if err := s.ExpireMeshPeerSession(key.NewNode().Public()); err == nil {
		t.Fatal("accepted a non-mesh peer")
	}
	if err := s.ExpireMeshPeerSession(peerKey); err != nil {
		t.Fatal(err)
	}
	if p := s.Status().Peer[peerKey]; p == nil || !p.LastHandshake.Equal(prior.LastHandshake) || p.TxBytes < prior.TxBytes {
		t.Fatal("expiry lost peer state or initiated a handshake")
	}
	if err := send(0, 1, 8); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case <-ctx.Done():
			t.Fatal("first packet after expiry was not delivered")
		case r := <-rx[1]:
			if r.tag != 8 {
				continue
			}
			if !s.Status().Peer[peerKey].LastHandshake.After(prior.LastHandshake) {
				t.Fatal("packet sent with stale key")
			}
		}
		break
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
	if err := servers[0].SendMeshPackets(ctx, [][]byte{makePacket(0, 1, 6), makePacket(0, 2, 7)}); err != ErrUnknownMeshDestination {
		t.Fatalf("mixed revoked batch: %v", err)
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

func TestMeshHomeRelayOrder(t *testing.T) {
	r := &tailcfg.DERPRegion{RegionID: 304, Nodes: []*tailcfg.DERPNode{{HostName: "one.example"}, {HostName: "two.example"}}}
	b := newLocoBackend(key.NewNode(), NewPresharedKey())
	b.dm = &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{304: r}}
	s := &Server{lb: b}
	ci := ConnInfo{ServerPublic: NodePublic{b.pub}, Region: []*tailcfg.DERPRegion{r}}
	adv, err := ParseAddr(ci.Addr())
	if err != nil {
		t.Fatal(err)
	}
	nodes := adv.Region[0].Nodes
	nodes[0], nodes[1] = nodes[1], nodes[0]
	if got, err := s.MeshHomeDERP(adv.Region[0]); err != nil || got != 304 {
		t.Fatalf("reordered region: %d %v", got, err)
	}
	nodes[0].DERPPort = 1234
	if _, err := s.MeshHomeDERP(adv.Region[0]); err == nil {
		t.Fatal("accepted untrusted relay port")
	}
}

func TestDERPCatalogCacheByMode(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		regions := map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1}}
		if r.Header.Get("Tailcat-Mode") == "client" {
			regions[2] = &tailcfg.DERPRegion{RegionID: 2}
		}
		json.NewEncoder(w).Encode(&tailcfg.DERPMap{Regions: regions})
	}))
	defer s.Close()
	cache := new(memDERPMapCache)
	if _, err := fetchDERPMap(t.Context(), s.URL, "server", cache); err != nil {
		t.Fatal(err)
	}
	dm, err := fetchDERPMap(t.Context(), s.URL, "client", cache)
	if err != nil || dm.Regions[2] == nil {
		t.Fatalf("cached restricted map: %v", err)
	}
}

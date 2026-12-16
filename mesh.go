// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

// MeshPeer is an authorized IPv4 host in the server's shared WireGuard engine.
// PresharedKey is the secret advertised by this peer, not the negotiated pair key.
type MeshPeer struct {
	Key          key.NodePublic
	Address      netip.Addr
	DiscoKey     key.DiscoPublic
	HomeDERP     tailcfg.DERPRegionID
	PresharedKey PresharedKey
}

type meshTable struct {
	byKey map[key.NodePublic]MeshPeer
	byIP  map[netip.Addr]key.NodePublic
}

// MeshHomeDERP resolves a compact Tailcat address's region in the local map.
// Embedded region IDs are renumbered when parsed: compare relay endpoints,
// not the synthetic ID. Never install relay configuration supplied by a peer.
func (s *Server) MeshHomeDERP(remote *tailcfg.DERPRegion) (tailcfg.DERPRegionID, error) {
	if s.lb != nil && remote != nil && len(remote.Nodes) != 0 {
		for id, r := range s.lb.dm.Regions {
			ci := ConnInfo{Region: []*tailcfg.DERPRegion{r}, ServerPublic: NodePublic{s.lb.pub}}
			canonical, err := ParseAddr(ci.Addr())
			if err == nil && len(canonical.Region) == 1 && sameRelayNodes(canonical.Region[0].Nodes, remote.Nodes) {
				return id, nil
			}
		}
	}
	return 0, errors.New("native mesh peer uses an unknown DERP region")
}

// The automatic selector shuffles nodes before advertising the region.
func sameRelayNodes(a, b []*tailcfg.DERPNode) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[tailcfg.DERPNode]int, len(a))
	for _, n := range a {
		if n == nil {
			return false
		}
		counts[*n]++
	}
	for _, n := range b {
		if n == nil || counts[*n] == 0 {
			return false
		}
		counts[*n]--
	}
	return true
}

func newMeshTable(local netip.Addr, self key.NodePublic, psk PresharedKey, peers []MeshPeer) (*meshTable, error) {
	if !local.Is4() || self.IsZero() || psk.IsZero() {
		return nil, errors.New("missing local mesh identity or address")
	}
	t := &meshTable{byIP: make(map[netip.Addr]key.NodePublic, len(peers)), byKey: make(map[key.NodePublic]MeshPeer, len(peers))}
	for _, p := range peers {
		if !p.Address.Is4() || p.Address == local || p.Key.IsZero() || p.Key == self || p.DiscoKey.IsZero() || p.HomeDERP <= 0 || p.PresharedKey.IsZero() {
			return nil, errors.New("invalid mesh peer")
		}
		if _, dup := t.byKey[p.Key]; dup {
			return nil, errors.New("duplicate mesh key")
		}
		if _, dup := t.byIP[p.Address]; dup {
			return nil, errors.New("duplicate mesh address")
		}
		if self.Compare(p.Key) < 0 {
			p.PresharedKey = psk
		}
		t.byIP[p.Address] = p.Key
		t.byKey[p.Key] = p
	}
	return t, nil
}

// ExpireMeshPeerSession marks an authorized mesh peer's outbound WireGuard
// keys as expired without changing the peer, its routes or discovery state.
// The next packet initiates a handshake. Inactive peers stay lazy.
// As with ReplaceMeshPeers, calls must not race Close.
func (s *Server) ExpireMeshPeerSession(k key.NodePublic) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	b := s.lb
	if b == nil || s.OnMeshPacket == nil {
		return errors.New("mesh server not started")
	}
	b.mu.Lock()
	known := b.mesh != nil && !b.mesh.byKey[k].Key.IsZero()
	b.mu.Unlock()
	if !known {
		return errors.New("unknown mesh peer")
	}
	b.sys.Engine.Get().ExpireDevicePeerKeypairs(k)
	return nil
}

// ReplaceMeshPeers installs a complete snapshot. Calls must not race Close.
// The initial mode requires the peers' DERP regions to exist in this server's map.
func (s *Server) ReplaceMeshPeers(peers []MeshPeer) error {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	b := s.lb
	if b == nil || s.OnMeshPacket == nil {
		return errors.New("mesh server not started")
	}
	t, err := newMeshTable(s.MeshAddress, b.pub, b.presharedKey, peers)
	if err != nil {
		return err
	}
	for _, p := range t.byKey {
		if b.dm.Regions[p.HomeDERP] == nil {
			return fmt.Errorf("unknown mesh DERP region %d", p.HomeDERP)
		}
	}
	b.mu.Lock()
	old := b.mesh
	for ip, k := range t.byIP {
		if prior, ok := b.meshOwners[ip]; ok && prior != k {
			b.mu.Unlock()
			return errors.New("native address reassignment requires reopening the engine")
		}
	}
	if old != nil && maps.Equal(old.byKey, t.byKey) {
		b.mu.Unlock()
		return nil
	}
	for k := range t.byKey {
		if _, exists := b.clients[k]; exists && (old == nil || old.byKey[k].Key.IsZero()) {
			b.mu.Unlock()
			return errors.New("mesh key already used by bootstrap client")
		}
	}
	// Withdraw changed bindings from the active device before installing replacements.
	var changed []key.NodePublic
	if old != nil {
		for k, p := range old.byKey {
			if t.byKey[k] != p {
				delete(b.clients, k)
				changed = append(changed, k)
			}
		}
	}
	keep := &meshTable{byKey: make(map[key.NodePublic]MeshPeer), byIP: make(map[netip.Addr]key.NodePublic)}
	if old != nil {
		for k, p := range old.byKey {
			if t.byKey[k] == p {
				keep.byIP[p.Address] = k
				keep.byKey[k] = p
			}
		}
	}
	b.mesh = keep
	b.mu.Unlock()
	e := b.sys.Engine.Get()
	for _, k := range changed {
		e.SyncDevicePeer(k)
	}
	b.mu.Lock()
	for k, p := range t.byKey {
		if _, ok := keep.byKey[k]; ok {
			continue
		}
		if b.nextClientID < 2 {
			b.nextClientID = 2
		}
		id := b.nextClientID
		b.nextClientID++
		if b.clients == nil {
			b.clients = make(map[key.NodePublic]*tailcfg.Node)
		}
		b.clients[k] = &tailcfg.Node{ID: id, StableID: tailcfg.StableNodeID(fmt.Sprint(id)), Key: k, DiscoKey: p.DiscoKey, Addresses: []netip.Prefix{pfxOf(p.Address)}, AllowedIPs: []netip.Prefix{pfxOf(p.Address)}, HomeDERP: p.HomeDERP}
	}
	b.mesh = t
	if b.meshOwners == nil {
		b.meshOwners = make(map[netip.Addr]key.NodePublic)
	}
	maps.Copy(b.meshOwners, t.byIP)
	b.setNetworkMapLocked()
	b.mu.Unlock()
	go b.advertiseEndpoints()
	return nil
}

// MaxMeshBatchSize bounds a single injection into the shared WireGuard reader.
const MaxMeshBatchSize = 16

// ErrUnknownMeshDestination indicates that no packets were queued because a
// destination did not have an active mesh binding.
var ErrUnknownMeshDestination = errors.New("unknown mesh destination")

// SendMeshPacket injects one cluster IPv4 packet.
func (s *Server) SendMeshPacket(ctx context.Context, buf []byte) error {
	return s.SendMeshPackets(ctx, [][]byte{buf})
}

// SendMeshPackets validates the entire batch against one mesh snapshot before
// injection. Callers retain their buffers and enforce membership policy.
func (s *Server) SendMeshPackets(ctx context.Context, packets [][]byte) error {
	b := s.lb
	if b == nil || s.OnMeshPacket == nil || len(packets) > MaxMeshBatchSize {
		return errors.New("invalid outbound mesh batch")
	}
	if len(packets) == 0 {
		return nil
	}
	b.mu.Lock()
	for _, buf := range packets {
		if len(buf) < 20 || buf[0]>>4 != 4 || netip.AddrFrom4([4]byte(buf[12:16])) != s.MeshAddress {
			b.mu.Unlock()
			return errors.New("invalid outbound mesh packet")
		}
		dst := netip.AddrFrom4([4]byte(buf[16:20]))
		if b.mesh == nil || b.mesh.byIP[dst].IsZero() {
			b.mu.Unlock()
			return ErrUnknownMeshDestination
		}
	}
	b.mu.Unlock()
	t := b.sys.Tun.Get()
	if len(packets) == 1 {
		return t.InjectOutboundContext(ctx, slices.Clone(packets[0]))
	}
	owned := make([][]byte, len(packets))
	for i, p := range packets {
		owned[i] = slices.Clone(p)
	}
	return t.InjectOutboundBatchContext(ctx, owned)
}

func (s *Server) installMeshIngress(b *locoBackend) {
	tun := b.sys.Tun.Get()
	previous := tun.PreFilterPacketInboundFromWireGuard
	tun.PreFilterPacketInboundFromWireGuard = func(p *packet.Parsed, w *tstun.Wrapper) filter.Response {
		if p.Dst.Addr() == s.MeshAddress {
			b.mu.Lock()
			var k key.NodePublic
			if b.mesh != nil {
				k = b.mesh.byIP[p.Src.Addr()]
			}
			b.mu.Unlock()
			if !k.IsZero() {
				s.OnMeshPacket(k, p.Buffer())
			}
			return filter.DropSilently
		}
		if previous != nil {
			return previous(p, w)
		}
		return filter.Accept
	}
}

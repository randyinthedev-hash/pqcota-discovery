// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-discovery/collectors/network"
	"github.com/randyinthedev-hash/pqcota-discovery/pkg/discovery/procs"
	"google.golang.org/protobuf/proto"
)

// v0.26.0: 같은 창 안에서도 협상 결과(그룹·cipher)가 다르면 다른 기록이다. 연결 단계의 고유 튜플 집계는 그대로다.

const (
	g25519 = "x25519"
	gMLKEM = "X25519MLKEM768"
	c128   = "TLS_AES_128_GCM_SHA256"
	c256   = "TLS_AES_256_GCM_SHA384"
	c12    = "ECDHE-ECDSA-AES128-GCM-SHA256"
)

func tuple(localPort int) network.ConnTuple {
	return network.TupleFor("n1", discoveryv1.EdgeRole_EDGE_ROLE_CLIENT, "172.20.0.3", uint16(localPort), "172.20.0.2", 4433)
}

func ch(port int) network.Observation {
	return network.Observation{Conn: tuple(port), HS: &network.Handshake{Protocol: "TLS", Role: "client"}}
}

func sh(port int, group, cipher string) network.Observation {
	return network.Observation{Conn: tuple(port), HS: &network.Handshake{Protocol: "TLS", Role: "server", NegotiatedGroup: group, Cipher: cipher}}
}

// hrrBytes — RFC 8446 §4.1.3의 HelloRetryRequest 레코드(random 고정값, key_share에 그룹만). 집계 시험도 이 바이트를
// 파서에 통과시켜 쓴다 — 파서가 HRR을 구분하지 못하면 N6c도 실패한다.
var hrrBytes = func() []byte {
	body := []byte{0x03, 0x03,
		0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
		0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
		0x00,       // session_id (empty)
		0x13, 0x02, // cipher_suite: TLS_AES_256_GCM_SHA384
		0x00,       // compression_method
		0x00, 0x0c, // extensions length
		0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS1.3
		0x00, 0x33, 0x00, 0x02, 0x11, 0xec, // key_share: selected_group X25519MLKEM768
	}
	msg := append([]byte{0x02, 0x00, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(msg) >> 8), byte(len(msg))}, msg...)
}()

// hrr — HelloRetryRequest 관측(파서를 거친 것).
func hrr(port int) network.Observation {
	hs, err := network.ParseTLSHandshake(hrrBytes)
	if err != nil {
		panic(err)
	}
	return network.Observation{Conn: tuple(port), HS: hs}
}

// conn1 — 연결 하나의 ClientHello·ServerHello.
func conn1(port int, group, cipher string) []network.Observation {
	return []network.Observation{ch(port), sh(port, group, cipher)}
}

// oneApp — 모든 연결이 같은 앱.
func oneApp(string, uint32, string, uint32) procs.Attribution {
	return procs.Attribution{Key: "/usr/sbin/nginx", Kind: "exe-path"}
}

// records — 엣지를 "그룹/cipher=횟수"로 정렬해 적는다. 횟수 합이 고유 튜플 수와 같은지도 잰다(§3 불변식).
func records(t *testing.T, a aggregated) string {
	t.Helper()
	var out []string
	var sum uint64
	for _, e := range a.edges {
		out = append(out, fmt.Sprintf("%s/%s=%d", e.GetNegotiatedGroup(), e.GetCipher(), e.GetObservedCount()))
		sum += e.GetObservedCount()
	}
	if sum != uint64(a.conns) {
		t.Errorf("observed_count sum %d != connections %d", sum, a.conns)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func reversed(obs []network.Observation) []network.Observation {
	out := make([]network.Observation, len(obs))
	for i, o := range obs {
		out[len(obs)-1-i] = o
	}
	return out
}

func run(obs []network.Observation) aggregated { return aggregate(obs, nil, oneApp) }

// N1 — 그룹만 다른 연결 둘씩을 섞은 순서로. 처음 본 값만 남지 않고 결과별 기록 둘이다. 순서를 뒤집어도 같다.
func TestGroupOnlyDiffersMakesTwoRecords(t *testing.T) {
	var obs []network.Observation
	obs = append(obs, conn1(41000, gMLKEM, c128)...)
	obs = append(obs, conn1(41001, g25519, c128)...)
	obs = append(obs, conn1(41002, gMLKEM, c128)...)
	obs = append(obs, conn1(41003, g25519, c128)...)
	want := "X25519MLKEM768/TLS_AES_128_GCM_SHA256=2 x25519/TLS_AES_128_GCM_SHA256=2"
	for _, in := range [][]network.Observation{obs, reversed(obs)} {
		if got := records(t, run(in)); got != want {
			t.Errorf("records %q, want %q", got, want)
		}
	}
}

// N2 — cipher만 다른 연결.
func TestCipherOnlyDiffersMakesTwoRecords(t *testing.T) {
	obs := append(conn1(41000, g25519, c256), conn1(41001, g25519, c128)...)
	obs = append(obs, conn1(41002, g25519, c256)...)
	if got, want := records(t, run(obs)), "x25519/TLS_AES_128_GCM_SHA256=1 x25519/TLS_AES_256_GCM_SHA384=2"; got != want {
		t.Errorf("records %q, want %q", got, want)
	}
}

// N3 — 협상 결과가 같은 연결 셋은 기록 하나, 횟수 3이다(B2 유지).
func TestSameNegotiationStaysOneRecord(t *testing.T) {
	var obs []network.Observation
	for i := 0; i < 3; i++ {
		obs = append(obs, conn1(41000+i, g25519, c128)...)
	}
	if got, want := records(t, run(obs)), "x25519/TLS_AES_128_GCM_SHA256=3"; got != want {
		t.Errorf("records %q, want %q", got, want)
	}
}

// N4 — ServerHello를 못 본 연결은 값이 있는 기록에 섞이지 않고, 값을 빌려 오지도 않는다. 순서에 관계없다.
func TestUnseenNegotiationIsItsOwnRecord(t *testing.T) {
	obs := []network.Observation{ch(41000)}
	obs = append(obs, conn1(41001, g25519, c128)...)
	obs = append(obs, conn1(41002, g25519, c128)...)
	want := "/=1 x25519/TLS_AES_128_GCM_SHA256=2"
	for _, in := range [][]network.Observation{obs, reversed(obs)} {
		if got := records(t, run(in)); got != want {
			t.Errorf("records %q, want %q", got, want)
		}
	}
}

// N5 — TLS 1.2: ServerHello에 cipher만 있다. 그룹이 없어도 cipher가 남는다(v0.25.0까지는 버려졌다).
func TestTLS12CipherIsKept(t *testing.T) {
	obs := append(conn1(41000, "", c12), conn1(41001, "", c12)...)
	if got, want := records(t, run(obs)), "/ECDHE-ECDSA-AES128-GCM-SHA256=2"; got != want {
		t.Errorf("records %q, want %q", got, want)
	}
}

// N6b — ClientHello·HRR·ClientHello·ServerHello는 연결 하나이고, 값은 ServerHello에서 온다.
// N6c — ClientHello·HRR만 보고 끝난 연결은 빈 값이다. HRR의 그룹을 협상 결과로 쓰지 않는다.
func TestHelloRetryRequest(t *testing.T) {
	full := []network.Observation{ch(41000), hrr(41000), ch(41000), sh(41000, gMLKEM, c256)}
	if got, want := records(t, run(full)), "X25519MLKEM768/TLS_AES_256_GCM_SHA384=1"; got != want {
		t.Errorf("HRR then ServerHello: records %q, want %q", got, want)
	}
	cut := []network.Observation{ch(41001), hrr(41001)}
	if got, want := records(t, run(cut)), "/=1"; got != want {
		t.Errorf("HRR without a ServerHello: records %q, want %q — the requested group is not a negotiated one", got, want)
	}
}

// permutations — obs의 모든 순열.
func permutations(obs []network.Observation) [][]network.Observation {
	if len(obs) <= 1 {
		return [][]network.Observation{append([]network.Observation(nil), obs...)}
	}
	var out [][]network.Observation
	for i := range obs {
		rest := append(append([]network.Observation(nil), obs[:i]...), obs[i+1:]...)
		for _, p := range permutations(rest) {
			out = append(out, append([]network.Observation{obs[i]}, p...))
		}
	}
	return out
}

// N7 — 한 튜플에서 비어 있지 않은 서로 다른 값을 보면 협상 충돌이다. 연결은 하나, 횟수 1이고, 그룹·cipher를
// 모두 비우며 다시 채우지 않는다. 진단은 하나다. 메시지의 모든 순열과 재전송(같은 메시지 반복)에 결과가 같다.
func TestNegotiationConflictEmptiesTheConnection(t *testing.T) {
	cases := map[string][]network.Observation{
		"group conflict":  {ch(41000), sh(41000, g25519, c128), sh(41000, gMLKEM, c128)},
		"cipher conflict": {ch(41000), sh(41000, g25519, c128), sh(41000, g25519, c256)},
		// 충돌 뒤에 오는, 앞의 값과 같은 ServerHello도 다시 채우지 않는다(재전송 포함).
		"conflict then a repeat": {ch(41000), sh(41000, g25519, c128), sh(41000, gMLKEM, c256), sh(41000, g25519, c128), sh(41000, g25519, c128)},
	}
	for name, obs := range cases {
		for _, p := range permutations(obs) {
			a := run(p)
			if got, want := records(t, a), "/=1"; got != want {
				t.Fatalf("%s %v: records %q, want %q", name, order(p), got, want)
			}
			if len(a.conflicts) != 1 {
				t.Fatalf("%s %v: %d conflict lines, want 1", name, order(p), len(a.conflicts))
			}
		}
	}
	// 진단 줄은 본 값을 정렬해 적으므로 순서에 흔들리지 않는다.
	a := run([]network.Observation{sh(41000, gMLKEM, c256), ch(41000), sh(41000, g25519, c128)})
	if want := "172.20.0.3:41000 ↔ 172.20.0.2:4433: groups [X25519MLKEM768 x25519] ciphers [TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384]"; a.conflicts[0] != want {
		t.Errorf("conflict line %q, want %q", a.conflicts[0], want)
	}
}

// N7b — 충돌이 아닌 것: 같은 값의 재전송, 그룹 없는 ServerHello와 그룹 있는 ServerHello(cipher 같음).
func TestNotAConflict(t *testing.T) {
	cases := map[string][]network.Observation{
		"retransmitted":         {ch(41000), sh(41000, g25519, c128), sh(41000, g25519, c128)},
		"group missing in one":  {ch(41000), sh(41000, "", c128), sh(41000, g25519, c128)},
		"HRR before the result": {ch(41000), hrr(41000), ch(41000), sh(41000, g25519, c128)},
	}
	for name, obs := range cases {
		for _, p := range permutations(obs) {
			a := run(p)
			if got, want := records(t, a), "x25519/TLS_AES_128_GCM_SHA256=1"; got != want || len(a.conflicts) != 0 {
				t.Fatalf("%s %v: records %q (want %q), conflicts %v", name, order(p), got, want, a.conflicts)
			}
		}
	}
}

// N8 — 값에 구분자가 들어가도 경계가 옮겨지지 않는다. 키를 「|」로 이었다면 두 연결이 한 기록으로 접힌다.
func TestKeyBoundariesHold(t *testing.T) {
	obs := append(conn1(41000, "a|b", "c"), conn1(41001, "a", "b|c")...)
	if got, want := records(t, run(obs)), "a/b|c=1 a|b/c=1"; got != want {
		t.Errorf("records %q, want %q", got, want)
	}
}

func order(obs []network.Observation) string {
	var s []string
	for _, o := range obs {
		switch {
		case o.HS.Role == "client":
			s = append(s, "CH")
		case o.HS.HelloRetry:
			s = append(s, "HRR")
		default:
			s = append(s, "SH("+o.HS.NegotiatedGroup+","+o.HS.Cipher+")")
		}
	}
	return strings.Join(s, " ")
}

// aggregateV025 — v0.25.0의 aggregate를 그대로 옮긴 것(같은 입력 대조용, 계획 §6). 연결 단계는 첫 메시지의 값에
// 그룹이 있을 때만 그룹·cipher를 함께 채우고, 기록 키에 그룹·cipher가 없다.
func aggregateV025(obs []network.Observation, attribute attributeFunc) []*discoveryv1.ObservedEdge {
	fill := func(into, e *discoveryv1.ObservedEdge) {
		if into.GetNegotiatedGroup() == "" && e.GetNegotiatedGroup() != "" {
			into.NegotiatedGroup = e.GetNegotiatedGroup()
			into.Cipher = e.GetCipher()
		}
	}
	type conn struct {
		tuple network.ConnTuple
		edge  *discoveryv1.ObservedEdge
	}
	var conns []*conn
	byConn := map[string]*conn{}
	for _, o := range obs {
		e := network.BuildEdge(o.Conn, o.HS)
		k := fmt.Sprintf("%s|%d|%d|%s|%s", e.GetSrcNodeId(), e.GetRole(), e.GetProtocol(), o.Conn.LocalAddr, o.Conn.RemoteAddr)
		if c, ok := byConn[k]; ok {
			fill(c.edge, e)
			continue
		}
		c := &conn{tuple: o.Conn, edge: e}
		byConn[k] = c
		conns = append(conns, c)
	}
	byKey := map[string]*discoveryv1.ObservedEdge{}
	var out []*discoveryv1.ObservedEdge
	for _, c := range conns {
		a := attributeConn(c.tuple, attribute)
		e := c.edge
		e.AppKey, e.AppKeyKind = a.Key, a.Kind
		k := fmt.Sprintf("%s|%s|%d|%d|%d|%s|%s", e.GetSrcNodeId(), e.GetDstAddr(), e.GetPort(), e.GetProtocol(), e.GetRole(), e.GetAppKey(), e.GetAppKeyKind())
		if ex, ok := byKey[k]; ok {
			ex.ObservedCount += e.GetObservedCount()
			fill(ex, e)
			continue
		}
		byKey[k] = e
		out = append(out, e)
	}
	return out
}

func edgesString(es []*discoveryv1.ObservedEdge) string {
	var out []string
	for _, e := range es {
		out = append(out, fmt.Sprintf("%s/%s=%d", e.GetNegotiatedGroup(), e.GetCipher(), e.GetObservedCount()))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// TestSameInputAsV025 — 같은 메시지 목록을 v0.25.0 집계와 새 집계에 넣는다(계획 §6). 기록마다 협상 결과가 하나이고
// 누락·충돌·HRR만 끝난 연결이 없으면 기록이 바이트까지 같다. 아니면 표의 행대로 다르다.
func TestSameInputAsV025(t *testing.T) {
	same := func(obs []network.Observation) {
		t.Helper()
		oldE, newE := aggregateV025(obs, oneApp), run(obs).edges
		if len(oldE) != len(newE) {
			t.Fatalf("%d records before, %d now", len(oldE), len(newE))
		}
		for i := range oldE {
			a, _ := proto.MarshalOptions{Deterministic: true}.Marshal(oldE[i])
			b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(newE[i])
			if string(a) != string(b) {
				t.Errorf("record %d differs: %v → %v", i, oldE[i], newE[i])
			}
		}
	}
	// 첫 행: 결과가 하나인 기록 둘(포트가 다른 서비스가 아니라 같은 상대·앱이지만 TLS 1.3 결과 하나뿐)
	uniform := append(conn1(41000, g25519, c128), conn1(41001, g25519, c128)...)
	same(uniform)
	same(append(uniform, ch(41002), hrr(41002), ch(41002), sh(41002, g25519, c128))) // HRR 뒤에 ServerHello가 온 연결도 결과가 하나면 같다

	// v0.25.0 파서는 HRR을 보통 ServerHello로 읽었다(요청 그룹과 cipher를 채웠다). 같은 바이트의 옛 파서 출력이다.
	hrrV025 := sh(41000, gMLKEM, c256)
	cases := []struct {
		name        string
		obs         []network.Observation
		before, now string
		oldObs      []network.Observation // 옛 파서 출력이 다를 때만
	}{
		{"results mixed in one record", append(conn1(41000, g25519, c256), conn1(41001, g25519, c128)...),
			"x25519/TLS_AES_256_GCM_SHA384=2", "x25519/TLS_AES_128_GCM_SHA256=1 x25519/TLS_AES_256_GCM_SHA384=1", nil},
		{"an unseen negotiation counted in a record with values", append(conn1(41000, g25519, c128), ch(41001)),
			"x25519/TLS_AES_128_GCM_SHA256=2", "/=1 x25519/TLS_AES_128_GCM_SHA256=1", nil},
		{"TLS 1.2", conn1(41000, "", c12), "/=1", "/ECDHE-ECDSA-AES128-GCM-SHA256=1", nil},
		{"ended after a HelloRetryRequest", []network.Observation{ch(41000), hrr(41000)},
			"X25519MLKEM768/TLS_AES_256_GCM_SHA384=1", "/=1", []network.Observation{ch(41000), hrrV025}},
		{"conflict on one tuple", []network.Observation{ch(41000), sh(41000, g25519, c128), sh(41000, gMLKEM, c128)},
			"x25519/TLS_AES_128_GCM_SHA256=1", "/=1", nil},
	}
	for _, c := range cases {
		old := c.obs
		if c.oldObs != nil {
			old = c.oldObs
		}
		if got := edgesString(aggregateV025(old, oneApp)); got != c.before {
			t.Errorf("%s: v0.25.0 gave %q, want %q", c.name, got, c.before)
		}
		if got := edgesString(run(c.obs).edges); got != c.now {
			t.Errorf("%s: now %q, want %q", c.name, got, c.now)
		}
	}
}

// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-discovery/collectors/network"
	"github.com/randyinthedev-hash/pqcota-discovery/pkg/discovery/procs"
)

// attributeFunc — 연결 하나(로컬·원격 끝점)의 앱을 짚는다. 실행 때는 procs.Attributor.Conn이고, 시험은
// 가짜를 넣는다.
type attributeFunc func(localIP string, localPort uint32, remoteIP string, remotePort uint32) procs.Attribution

// aggregate — 관측(핸드셰이크 메시지)을 연결로 모으고, 연결마다 앱을 짚은 뒤, 협상 결과와 앱 키별로 엣지를 만든다.
//
//  1. **연결로 모은다.** TLS는 ClientHello와 ServerHello가 따로 관측된다. 같은 연결(출발 포트까지 같은
//     것)의 관측은 하나로 합친다. 그래서 observed_count는 **핸드셰이크를 관측한 고유 연결 튜플의 수**다. 같은
//     튜플이 구간 안에서 재사용되면 따로 세지 않는다. 협상 그룹과 cipher는 **필드마다 따로**, 값이 있는
//     관측에서 채운다(TLS 1.2의 ServerHello에는 cipher만 있다). HelloRetryRequest는 값을 주지 않는다(파서가
//     비워 둔다). 한 튜플에서 비어 있지 않은 서로 다른 값을 보면 **협상 충돌**이다 — 그 연결의 그룹과 cipher를
//     모두 비우고 다시 채우지 않는다. 판정은 본 값의 집합으로 하므로 메시지 순서·재전송에 흔들리지 않는다.
//  2. **연결마다 앱을 짚는다.** 두 끝점이 맞는 소켓 하나로 짚는다([procs.Attributor.Conn]). 못 짚으면
//     앱 키를 비우고 사유를 센다. 같은 목적지의 다른 연결로 대신 짚지 않는다.
//  3. **협상 결과와 앱 키별로 묶는다.** 묶는 키는 (관측 노드, 상대, 포트, 프로토콜, 역할, 앱 키, 종류,
//     협상 그룹, cipher)다. 클라이언트의 출발 포트는 넣지 않는다 — 같은 서비스가 같은 결과로 다시 붙은 연결은
//     한 엣지로 모이고, 그룹이나 cipher가 다르면 엣지 둘이 된다. 빈 값도 값이다: 협상을 보지 못한 연결은
//     값이 있는 엣지에 섞이지 않고 빈 값의 엣지로 모인다.
//
// aggregated — aggregate의 결과.
type aggregated struct {
	edges        []*discoveryv1.ObservedEdge // 처음 본 순서
	conns        int                         // 본 연결(고유 튜플) 수 = 엣지 observed_count의 합
	unattributed map[string]int              // 못 짚은 사유 → 연결 수
	missed       []string                    // 못 짚은 연결 "로컬 → 원격: 사유"(stderr용. 결과에는 싣지 않는다)
	conflicts    []string                    // 협상 충돌 연결 "로컬 ↔ 원격: 본 값들"(stderr용. 결과에는 싣지 않는다)
}

// negotiated — 한 연결에서 본, 비어 있지 않은 그룹·cipher 값의 집합.
type negotiated struct {
	groups, ciphers map[string]bool
}

func (n *negotiated) add(e *discoveryv1.ObservedEdge) {
	if g := e.GetNegotiatedGroup(); g != "" {
		n.groups[g] = true
	}
	if c := e.GetCipher(); c != "" {
		n.ciphers[c] = true
	}
}

// one — 집합의 값이 하나면 그 값, 없으면 "", 둘 이상이면 충돌.
func one(m map[string]bool) (string, bool) {
	if len(m) > 1 {
		return "", false
	}
	for v := range m {
		return v, true
	}
	return "", true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// edgeKey — 엣지를 묶는 키. 필드마다 길이를 앞에 붙여 이어 값에 어떤 글자가 들어가도 경계가 옮겨지지 않는다.
func edgeKey(e *discoveryv1.ObservedEdge) string {
	var b strings.Builder
	for _, f := range []string{
		e.GetSrcNodeId(), e.GetDstAddr(), strconv.FormatUint(uint64(e.GetPort()), 10),
		e.GetProtocol().String(), e.GetRole().String(), e.GetAppKey(), e.GetAppKeyKind(),
		e.GetNegotiatedGroup(), e.GetCipher(),
	} {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
	}
	return b.String()
}

func aggregate(obs []network.Observation, self map[string]bool, attribute attributeFunc) aggregated {
	type conn struct {
		tuple network.ConnTuple
		edge  *discoveryv1.ObservedEdge
		seen  negotiated
	}
	var conns []*conn
	byConn := map[string]*conn{}
	for _, o := range obs {
		if o.HS == nil || !network.ShouldObserve(o.Conn, self) {
			continue
		}
		e := network.BuildEdge(o.Conn, o.HS)
		// 연결 하나 = 관측 노드·역할·프로토콜·두 끝점. 서버 기록은 dst_addr에 클라이언트 포트가 없으므로 원격 끝점까지 본다.
		k := fmt.Sprintf("%s|%d|%d|%s|%s", e.GetSrcNodeId(), e.GetRole(), e.GetProtocol(), o.Conn.LocalAddr, o.Conn.RemoteAddr)
		c, ok := byConn[k]
		if !ok {
			c = &conn{tuple: o.Conn, edge: e, seen: negotiated{groups: map[string]bool{}, ciphers: map[string]bool{}}}
			byConn[k] = c
			conns = append(conns, c)
		}
		c.seen.add(e)
	}

	out := aggregated{conns: len(conns), unattributed: map[string]int{}}
	byKey := map[string]*discoveryv1.ObservedEdge{}
	var order []string
	for _, c := range conns {
		e := c.edge
		g, okG := one(c.seen.groups)
		ci, okC := one(c.seen.ciphers)
		if okG && okC {
			e.NegotiatedGroup, e.Cipher = g, ci
		} else {
			// 협상 충돌: 어느 값이 이 연결의 협상인지 알 수 없다. 둘 다 비우고, 본 값은 진단에만 남긴다.
			e.NegotiatedGroup, e.Cipher = "", ""
			out.conflicts = append(out.conflicts, fmt.Sprintf("%s ↔ %s: groups [%s] ciphers [%s]",
				c.tuple.LocalAddr, c.tuple.RemoteAddr,
				strings.Join(sortedKeys(c.seen.groups), " "), strings.Join(sortedKeys(c.seen.ciphers), " ")))
		}
		a := attributeConn(c.tuple, attribute)
		if a.Key == "" {
			out.unattributed[a.Reason]++
			out.missed = append(out.missed, fmt.Sprintf("%s ↔ %s: %s", c.tuple.LocalAddr, c.tuple.RemoteAddr, a.Reason))
		}
		e.AppKey, e.AppKeyKind = a.Key, a.Kind
		k := edgeKey(e)
		if ex, ok := byKey[k]; ok {
			ex.ObservedCount += e.GetObservedCount()
			continue
		}
		byKey[k] = e
		order = append(order, k)
	}
	out.edges = make([]*discoveryv1.ObservedEdge, 0, len(order))
	for _, k := range order {
		out.edges = append(out.edges, byKey[k])
	}
	return out
}

// reasonBadTuple — 캡처가 준 끝점을 읽지 못했다. 정상 캡처에서는 나오지 않는다.
const reasonBadTuple = "the connection's endpoints could not be read — no socket lookup was made"

// attributeConn — 연결의 두 끝점을 풀어 앱을 짚는다.
func attributeConn(t network.ConnTuple, attribute attributeFunc) procs.Attribution {
	lip, lport, ok1 := splitAddr(t.LocalAddr)
	rip, rport, ok2 := splitAddr(t.RemoteAddr)
	if !ok1 || !ok2 {
		return procs.Attribution{Reason: reasonBadTuple}
	}
	return attribute(lip, lport, rip, rport)
}

// splitAddr — "ip:port" 또는 "[v6]:port". DstAddr는 IPv6도 괄호 없이 "a:b::c:443"로 적히므로 마지막
// 콜론에서 자른다.
func splitAddr(s string) (string, uint32, bool) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		i := strings.LastIndex(s, ":")
		if i <= 0 {
			return "", 0, false
		}
		host, port = s[:i], s[i+1:]
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || net.ParseIP(host) == nil {
		return "", 0, false
	}
	return host, uint32(n), true
}

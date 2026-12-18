// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package network

// Handshake — 하나의 핸드셰이크 관측 결과(파싱 산출). 복호화 없이 평문에서 뽑는 협상 정보만 담는다.
// 등급은 여기 없다 — 코어가 NegotiatedGroup에서 파생한다(§1.2).
type Handshake struct {
	Protocol        string   // "TLS" | "SSH"
	Role            string   // "client"(ClientHello/클라이언트 KEXINIT) | "server"(ServerHello)
	Version         string   // "TLS1.3" 등 (관측 가능할 때)
	Cipher          string   // 선택된 cipher suite (ServerHello) 또는 ""
	NegotiatedGroup string   // 실제 선택된 KEX 그룹(ServerHello key_share) 또는 관측된 최선호(client)
	OfferedGroups   []string // 후보 그룹(ClientHello supported_groups / SSH kex 목록)
	// HelloRetry — ServerHello 꼴의 HelloRetryRequest(RFC 8446 §4.1.3·§4.1.4)다. 이 메시지의 그룹은 「이 그룹으로
	// 다시 보내라」는 **요청**이고, cipher도 협상이 끝났다는 뜻이 아니다. 그래서 NegotiatedGroup·Cipher를 채우지 않는다.
	// 협상 결과는 뒤따르는 ServerHello에서만 온다. 역할 판정(Role "server")에는 쓴다.
	HelloRetry bool
}

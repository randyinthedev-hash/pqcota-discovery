// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

// 비-Linux 스텁 — 네트워크 관측은 AF_PACKET 원시 소켓이라 리눅스에서만 성립한다.
// 이 파일이 없으면 macOS·Windows에서 `go build ./...`가 "build constraints exclude all Go files"로
// 깨진다. 개발은 다른 OS에서도 하므로, 빌드는 되게 하되 **실행하면 정직히 거부**한다.
package main

import (
	"fmt"
	"os"

	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/version"
)

func main() {
	version.ExitIfRequested(os.Args[1:]) // 단독 --version·-version만 처리한다. 섞인 호출은 아래 규칙대로
	fmt.Fprintln(os.Stderr, "pqcota-netcap is Linux-only (AF_PACKET raw sockets, CAP_NET_RAW).")
	fmt.Fprintln(os.Stderr, "cross-compile the binary you put on the target node:")
	fmt.Fprintln(os.Stderr, "  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/pqcota-netcap")
	os.Exit(2)
}

// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package jvm

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

// 정찰이 파일시스템에서 읽는 것들 — OS를 가리지 않으므로 빌드 태그 밖에 둔다.

// targetPath — 대상 프로세스가 보는 경로 p를 스캐너가 열 수 있는 경로로. 리눅스에서는 늘 /proc/<pid>/root를 거친다.
//
// v0.28.0까지는 스캐너 쪽에 같은 경로가 있으면 그것을 먼저 열었다. 컨테이너 안 JVM의 JAVA_HOME이 호스트에도
// 있으면(다른 JDK) 그 파일을 읽었다(J4 재현: 대상은 21.0.13인데 호스트 쪽 release의 판을 냈다). 같은 네임스페이스의
// 프로세스면 /proc/<pid>/root가 /를 가리키므로 같은 파일이 열린다. 정찰이 이 JVM을 찾았다는 것은 /proc/<pid>/exe를
// 읽었다는 뜻이고, 그 권한이면 /proc/<pid>/root도 열린다. 열리지 않으면 값을 비운다 — 스캐너의 파일로 대신하지 않는다.
// pid가 없으면(런처 프로브: 스캐너가 띄운 java) 경로 그대로다. 리눅스가 아니면 네임스페이스가 없으므로 그대로다.
func targetPath(pid int, p string) string {
	if runtime.GOOS != "linux" || pid <= 0 {
		return p
	}
	return filepath.Join("/proc", strconv.Itoa(pid), "root", p)
}

// ReadRelease — <JavaHome>/release를 대상 프로세스의 루트 기준으로 읽는다(pid가 없으면 경로 그대로). 파일을 못 열면
// nil이다. 열었는데 키가 없으면 빈 칸이다 — 둘은 다르다. 지어내지 않는다(§2.5).
func ReadRelease(pid int, home string) *JDK {
	if home == "" {
		return nil
	}
	b, err := os.ReadFile(targetPath(pid, filepath.Join(home, "release")))
	if err != nil {
		return nil
	}
	r := parseRelease(string(b))
	return &r
}

// fileExists — attachCapable에 주입하는 실물 검사(순수 판별 로직과 I/O를 분리한다).
func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

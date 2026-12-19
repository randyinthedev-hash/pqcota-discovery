// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package jvm

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// release 파일의 네 키. J0 실측 모양 그대로다 — 배포판마다 있는 키가 다르고, 없는 키는 빈 칸이다.
func TestParseRelease(t *testing.T) {
	for name, c := range map[string]struct {
		in   string
		want JDK
	}{
		"Temurin 21": {`IMPLEMENTOR="Eclipse Adoptium"
IMPLEMENTOR_VERSION="Temurin-21.0.13+9"
JAVA_RUNTIME_VERSION="21.0.13+9-LTS"
JAVA_VERSION="21.0.13"
JAVA_VERSION_DATE="2026-10-20"`, JDK{"Eclipse Adoptium", "Temurin-21.0.13+9", "21.0.13", "21.0.13+9-LTS"}},
		"Temurin 8":  {"JAVA_VERSION=\"1.8.0_492\"\nIMPLEMENTOR=\"Eclipse Adoptium\"\n", JDK{Vendor: "Eclipse Adoptium", Version: "1.8.0_492"}},
		"Corretto 8": {"JAVA_VERSION=\"1.8.0_514\"\n", JDK{Version: "1.8.0_514"}},
		"키 없음":       {"OS_ARCH=\"x86_64\"\n", JDK{}},
	} {
		if got := parseRelease(c.in); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// J4 ★ 리눅스에서는 늘 대상 프로세스의 루트를 거친다. 스캐너 쪽에 같은 경로가 있어도 그것을 열지 않는다.
// (배포 바이너리 재현은 test-reports 2026-v0.29.0-jca-versions/j4.sh.)
func TestTargetPathAlwaysUsesProcessRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("리눅스 전용")
	}
	dir := t.TempDir() // 스캐너 쪽에 실제로 있는 경로
	if got, want := targetPath(4242, dir), filepath.Join("/proc/4242/root", dir); got != want {
		t.Errorf("targetPath = %q, want %q", got, want)
	}
	if got := targetPath(0, dir); got != dir {
		t.Errorf("pid 없음(런처 프로브)은 경로 그대로여야 한다: %q", got)
	}
	// 자기 자신의 루트로 읽으면 같은 파일이 열린다(같은 네임스페이스).
	if err := os.WriteFile(filepath.Join(dir, "release"), []byte("JAVA_VERSION=\"21.0.13\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := ReadRelease(os.Getpid(), dir); r == nil || r.Version != "21.0.13" {
		t.Errorf("자기 프로세스 루트로 읽지 못했다: %+v", r)
	}
	if r := ReadRelease(os.Getpid(), filepath.Join(dir, "none")); r != nil {
		t.Errorf("없는 파일인데 값이 있다: %+v", r)
	}
}

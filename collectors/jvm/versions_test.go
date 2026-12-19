// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package jvm_test

// JCA 판(pqcota#12, 계획 2026-12-20-jca-versions)의 수집기 쪽 시험.

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/randyinthedev-hash/pqcota-discovery/collectors/jvm"
)

const agentOut = `PQCOTA_PROVIDERS_BEGIN
0|SUN|21|sun.security.provider.Sun|
1|BC|1.84|org.bouncycastle.jce.provider.BouncyCastleProvider|ML-DSA,ML-KEM
PQCOTA_PROVIDERS_END
PQCOTA_JDK java.vendor=Eclipse+Adoptium
PQCOTA_JDK java.vendor.version=Temurin-21.0.13%2B9
PQCOTA_JDK java.version=21.0.13
PQCOTA_JDK java.runtime.version=21.0.13%2B9-LTS
PQCOTA_JDK provider.version_methods=str%2Cstr
`

// 에이전트의 JDK 줄: 퍼센트 인코딩을 풀고, 판을 읽은 방법을 프로바이더 순서대로 붙인다. 프로바이더 줄은 전과 같다.
func TestParseAgentJdkLines(t *testing.T) {
	c := jvm.ParseProviders(agentOut)
	want := &jvm.JDK{Vendor: "Eclipse Adoptium", VendorVersion: "Temurin-21.0.13+9", Version: "21.0.13", RuntimeVersion: "21.0.13+9-LTS"}
	if !reflect.DeepEqual(c.Runtime, want) {
		t.Fatalf("runtime %+v", c.Runtime)
	}
	if len(c.Providers) != 2 || c.Providers[1].Version != "1.84" || c.Providers[0].VersionMethod != jvm.VersionMethodStr || c.Providers[1].VersionMethod != jvm.VersionMethodStr {
		t.Fatalf("providers %+v", c.Providers)
	}
	// Java 8: java.vendor.version이 없고 판은 double이다.
	c8 := jvm.ParseProviders("0|SUN|1.8|sun.security.provider.Sun|\nPQCOTA_JDK java.vendor=Temurin\nPQCOTA_JDK java.version=1.8.0_492\nPQCOTA_JDK java.runtime.version=1.8.0_492-b09\nPQCOTA_JDK provider.version_methods=double\n")
	if c8.Runtime.VendorVersion != "" || c8.Runtime.Version != "1.8.0_492" || c8.Providers[0].VersionMethod != jvm.VersionMethodDouble {
		t.Fatalf("java 8: %+v %+v", c8.Runtime, c8.Providers)
	}
	// 옛 에이전트: JDK 줄이 없다 — 실행 중 JVM 출처가 없고, 판은 있지만 읽은 방법은 모른다.
	old := jvm.ParseProviders("0|SUN|21|sun.security.provider.Sun|\n")
	if old.Runtime != nil || old.Providers[0].Version != "21" || old.Providers[0].VersionMethod != "" {
		t.Fatalf("old agent: %+v %+v", old.Runtime, old.Providers)
	}
	// 방법의 수가 프로바이더 수와 다르면 어느 것이 어느 것인지 모르므로 싣지 않는다.
	odd := jvm.ParseProviders("0|SUN|21|x|\n1|BC|1.84|y|\nPQCOTA_JDK provider.version_methods=str\n")
	if odd.Providers[0].VersionMethod != "" || odd.Providers[1].VersionMethod != "" {
		t.Fatalf("method count mismatch: %+v", odd.Providers)
	}
}

func member(home string, rt, rel *jvm.JDK, c *jvm.Collected) jvm.Member {
	if c != nil {
		c.Runtime = rt
	}
	return jvm.Member{JVM: jvm.JVMProc{JavaHome: home, Release: rel, Cmdline: cmd("-jar", "/opt/pay/app.jar")}, Collected: c}
}

func attached(names ...string) *jvm.Collected {
	c := collected(false, names...)
	for i := range c.Providers {
		c.Providers[i].Version, c.Providers[i].VersionMethod, c.Providers[i].ClassName = "21", jvm.VersionMethodStr, "cls."+c.Providers[i].Name
	}
	return c
}

// 변형에 두 출처와 프로바이더 구조가 실린다. 두 출처의 판이 다르면 jdkMismatch에 칸 이름이 들고, 공급자 차이는 들지 않는다.
func TestInstanceCarriesJdkSourcesAndMismatch(t *testing.T) {
	rt := &jvm.JDK{Vendor: "Temurin", Version: "21.0.5", RuntimeVersion: "21.0.5+11"}
	rel := &jvm.JDK{Vendor: "Eclipse Adoptium", Version: "21.0.6", RuntimeVersion: "21.0.6+7"}
	r := jvm.BuildDeploymentResult("n", jvm.Deployment{Key: "k", Kind: jvm.KindJarPath,
		Members: []jvm.Member{member("/jdk", rt, rel, attached("SUN", "BC"))}})
	insts := instancesOf(t, r)
	in := insts[0]
	// J5 메모: 두 값을 그대로 적고, 원인은 가능성으로만 적는다.
	if n := r.GetCompleteness().GetNote(); !strings.Contains(n, "k: running JVM reports java.version 21.0.5 but /jdk/release says JAVA_VERSION 21.0.6") ||
		!strings.Contains(n, "java.runtime.version 21.0.5+11 but /jdk/release says JAVA_RUNTIME_VERSION 21.0.6+7") ||
		!strings.Contains(n, "may have been replaced after the JVM started") {
		t.Errorf("note %q", n)
	}
	if !reflect.DeepEqual(in.JdkRuntime, rt) || !reflect.DeepEqual(in.JdkRelease, rel) {
		t.Fatalf("sources %+v %+v", in.JdkRuntime, in.JdkRelease)
	}
	if strings.Join(in.JdkMismatch, ",") != "version,runtime_version" {
		t.Errorf("mismatch %v", in.JdkMismatch)
	}
	if len(in.Providers) != 2 || in.Providers[1].Name != "BC" || in.Providers[1].Version != "21" || in.Providers[1].VersionMethod != "str" || in.Providers[1].ClassName != "cls.BC" {
		t.Errorf("providers %+v", in.Providers)
	}
	// 공급자만 다르면 불일치가 아니다.
	insts = instancesOf(t, jvm.BuildDeploymentResult("n", jvm.Deployment{Key: "k", Kind: jvm.KindJarPath,
		Members: []jvm.Member{member("/jdk", &jvm.JDK{Vendor: "Temurin", Version: "1.8.0_492"}, &jvm.JDK{Vendor: "Eclipse Adoptium", Version: "1.8.0_492"}, attached("SUN"))}}))
	if len(insts[0].JdkMismatch) != 0 {
		t.Errorf("vendor difference counted as a mismatch: %v", insts[0].JdkMismatch)
	}
	if n := jvm.BuildDeploymentResult("n", jvm.Deployment{Key: "k", Kind: jvm.KindJarPath,
		Members: []jvm.Member{member("/jdk", &jvm.JDK{Vendor: "Temurin", Version: "1.8.0_492"}, &jvm.JDK{Vendor: "Eclipse Adoptium", Version: "1.8.0_492"}, attached("SUN"))}}).GetCompleteness().GetNote(); strings.Contains(n, "replaced") {
		t.Errorf("vendor difference got a mismatch note: %q", n)
	}
}

// J3 정적 폴백: 실행 중 JVM 출처가 없고, release는 있다. 프로바이더 판은 빈 값이고 서비스를 보지 않았다.
func TestStaticFallbackVariant(t *testing.T) {
	rel := &jvm.JDK{Vendor: "Eclipse Adoptium", Version: "21.0.13"}
	insts := instancesOf(t, jvm.BuildDeploymentResult("n", jvm.Deployment{Key: "k", Kind: jvm.KindJarPath,
		Members: []jvm.Member{member("/jdk", nil, rel, collected(true, "SUN", "BC"))}}))
	in := insts[0]
	if in.JdkRuntime != nil || !reflect.DeepEqual(in.JdkRelease, rel) || len(in.JdkMismatch) != 0 {
		t.Fatalf("sources %+v %+v %v", in.JdkRuntime, in.JdkRelease, in.JdkMismatch)
	}
	for _, p := range in.Providers {
		if p.Version != "" || p.VersionMethod != "" || p.ServicesSeen || len(p.PqcServices) != 0 {
			t.Errorf("static provider %+v", p)
		}
	}
	// 체인을 보지 못한 JVM도 release는 싣는다.
	insts = instancesOf(t, jvm.BuildDeploymentResult("n", jvm.Deployment{Key: "k", Kind: jvm.KindJarPath,
		Members: []jvm.Member{member("/jdk", nil, rel, attached("SUN")), {JVM: jvm.JVMProc{JavaHome: "/jdk2", Release: rel, Cmdline: cmd("-jar", "/opt/pay/app.jar")}, Err: errors.New("refused")}}}))
	for _, in := range insts {
		if !in.ChainObserved && !reflect.DeepEqual(in.JdkRelease, rel) {
			t.Errorf("unobserved variant lost its release: %+v", in.JdkRelease)
		}
	}
}

// J7·J7b ★ 변형 키는 보존하는 값 전부로 가른다. 이름 체인이 같아도 프로바이더의 판·판을 읽은 방법·클래스·서비스를
// 봤는지·PQC 서비스 가운데 하나만 달라도, 또 JDK 출처의 칸 하나만 달라도 다른 변형이다.
func TestVariantKeySplitsOnEveryPreservedValue(t *testing.T) {
	base := func() jvm.Member {
		return member("/jdk", &jvm.JDK{Version: "21.0.13"}, &jvm.JDK{Version: "21.0.13"}, attached("SUN", "BC"))
	}
	keyOf := func(m jvm.Member) string { return instanceKeys(t, m) }
	k0 := keyOf(base())
	for name, mut := range map[string]func(*jvm.Member){
		"BC 판":        func(m *jvm.Member) { m.Collected.Providers[1].Version = "1.85" },
		"판을 읽은 방법":    func(m *jvm.Member) { m.Collected.Providers[1].VersionMethod = jvm.VersionMethodDouble },
		"클래스":         func(m *jvm.Member) { m.Collected.Providers[1].ClassName = "other" },
		"서비스를 봤는지":    func(m *jvm.Member) { m.Collected.Providers[0].ServicesSeen = false },
		"PQC 서비스":     func(m *jvm.Member) { m.Collected.Providers[1].PQCServices = []string{"ML-KEM-768"} },
		"실행 중 JVM 판":  func(m *jvm.Member) { m.Collected.Runtime = &jvm.JDK{Version: "21.0.14"} },
		"실행 중 JVM 없음": func(m *jvm.Member) { m.Collected.Runtime = nil },
		"release 공급자": func(m *jvm.Member) { m.JVM.Release = &jvm.JDK{Vendor: "x", Version: "21.0.13"} },
		"release 없음":  func(m *jvm.Member) { m.JVM.Release = nil },
		"release 빈 값": func(m *jvm.Member) { m.JVM.Release = &jvm.JDK{} },
	} {
		m := base()
		mut(&m)
		if keyOf(m) == k0 {
			t.Errorf("%s가 다른데 같은 변형이다", name)
		}
	}
	// PQC 서비스의 순서만 다르면 같은 변형이다(정렬한다).
	a, b := base(), base()
	b.Collected.Providers[1].PQCServices = []string{"SLH-DSA-SHA2-128S", "ML-KEM-768", "ML-DSA-65"}
	if keyOf(a) != keyOf(b) {
		t.Error("서비스 순서만 다른데 다른 변형이다")
	}
}

// J7: 이름 체인은 같고 BC 판만 다른 JVM 둘 — 두 변형. finding의 provider_set은 이름 체인이라 차 있다.
func TestTwoBcVersionsAreTwoVariants(t *testing.T) {
	a, b := attached("SUN", "BC"), attached("SUN", "BC")
	b.Providers[1].Version = "1.85"
	r := jvm.BuildDeploymentResult("n", jvm.GroupDeployments([]jvm.Member{member("/jdk", nil, nil, a), member("/jdk", nil, nil, b)})[0])
	if insts := instancesOf(t, r); len(insts) != 2 {
		t.Fatalf("%d instances, want 2", len(insts))
	}
	if _, props := propsOf(t, r); props["pqcota:jca.provider_set"] != "SUN,BC" {
		t.Errorf("provider_set %q", props["pqcota:jca.provider_set"])
	}
}

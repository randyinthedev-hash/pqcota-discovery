// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package jvm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-discovery/pkg/discovery/procs"

	"google.golang.org/protobuf/types/known/timestamppb"
)

// JCA 식별 1단계(v0.12.0). 수집기가 발견한 JVM을 **배포본**으로 묶고, 그 안의 JVM을 **설정 변형**으로 센다.
// 결과는 배포본마다 하나다. 관측하지 못한 JVM도 변형으로 남긴다(체인 없음) — 정규화에서 묶으면 attach에
// 실패한 JVM이 배포본에 들어오지 못한다(그 JVM은 finding 없이 갭으로만 나갔다).
//
// 순수 함수다. /proc 읽기는 procscan.go에 있다.

// Kind — 배포본 키를 무엇으로 골랐나(계약의 JcaAxes.app_key_kind).
const (
	KindSystemdUnit     = procs.KindSystemdUnit
	KindSystemdUserUnit = procs.KindSystemdUserUnit
	KindJarPath         = "jar-path"
	KindJarName         = "jar-name" // 약한 키: cwd를 못 풀어 파일 이름만 남았다
	KindModule          = "module"
	KindMainClass       = "main-class"
	KindSourceFile      = "source-file"
	KindJavaHome        = "java-home"       // 약한 키: JDK 하나에 앱이 여럿일 수 있다
	KindExePath         = procs.KindExePath // 약한 키: JAVA_HOME도 못 짚었다
	KindLauncherDefault = "launcher-default"
)

// launch — 명령줄에서 읽은 JVM 옵션과 실행 대상. 실행 대상 뒤의 인자는 앱의 것이라 보지 않는다.
type launch struct {
	jar, module, mainClass, sourceFile string
	classpath                          []string
	secPropsSet                        bool
	secProps                           string
}

// parseLaunch — NUL로 끊긴 cmdline에서. 문법은 parseMainId와 같은 최소 범위다.
func parseLaunch(cmdline string) launch {
	var l launch
	args := strings.Split(strings.Trim(cmdline, "\x00"), "\x00")
	for i := 1; i < len(args); i++ { // argv[0]=java 런처
		a := args[i]
		switch a {
		case "-jar":
			if i+1 < len(args) {
				l.jar = args[i+1]
			}
			return l
		case "-m", "--module":
			if i+1 < len(args) {
				l.module, _, _ = strings.Cut(args[i+1], "/")
			}
			return l
		case "-cp", "-classpath", "--class-path":
			if i+1 < len(args) {
				l.classpath = strings.Split(args[i+1], ":")
				i++
			}
			continue
		case "-p", "--module-path":
			i++
			continue
		}
		// 같은 속성을 여러 번 주면 JVM은 마지막 것을 쓴다.
		if v, ok := strings.CutPrefix(a, "-Djava.security.properties"); ok {
			if v == "" || strings.HasPrefix(v, "=") {
				l.secPropsSet, l.secProps = true, strings.TrimPrefix(v, "=") // "==x"(덮어쓰기)는 "=x"로 남는다
			}
			continue
		}
		if strings.HasPrefix(a, "-") || a == "" {
			continue
		}
		if strings.HasSuffix(a, ".java") {
			l.sourceFile = a
		} else {
			l.mainClass = a
		}
		return l
	}
	return l
}

func absUnder(cwd, p string) (string, bool) {
	if filepath.IsAbs(p) {
		return filepath.Clean(p), true
	}
	if cwd == "" {
		return p, false
	}
	return filepath.Join(cwd, p), true
}

// DeploymentKey — 이 JVM이 속한 배포본의 키와 그 종류(결정 A, 계획 §3). 순서:
// systemd 서비스 → -jar 절대 경로 → 모듈 → main 클래스 + classpath → 소스 파일 → JAVA_HOME → exe.
// **키는 줄이지 않는다.** 코어가 컴포넌트 이름의 키로 finding id를 만든다(계약 README의 app_key_kind).
func DeploymentKey(j JVMProc) (key, kind string) {
	if k, kd := procs.ServiceKey(j.Cgroup); k != "" { // 규칙은 OpenSSL·엣지와 같다(결정 A)
		return k, kd
	}
	l := parseLaunch(j.Cmdline)
	switch {
	case l.jar != "":
		if p, ok := absUnder(j.Cwd, l.jar); ok {
			return p, KindJarPath
		}
		// cwd를 못 풀었다. 파일 이름만 남기고 약한 키로 알린다 — 같은 파일 이름의 JVM은 한 배포본으로 묶인다.
		return filepath.Base(l.jar), KindJarName
	case l.module != "":
		return l.module, KindModule
	case l.mainClass != "":
		if len(l.classpath) == 0 {
			return l.mainClass, KindMainClass
		}
		cp := make([]string, 0, len(l.classpath))
		for _, e := range l.classpath { // 순서를 보존한다(앞선 항목이 이긴다)
			p, _ := absUnder(j.Cwd, e)
			cp = append(cp, p)
		}
		return l.mainClass + "#" + sha256Hex(mustJSON(cp)), KindMainClass
	case l.sourceFile != "":
		p, _ := absUnder(j.Cwd, l.sourceFile)
		return p, KindSourceFile
	case j.JavaHome != "":
		return j.JavaHome, KindJavaHome
	default:
		return j.Exe, KindExePath
	}
}

// Member — 배포본 안의 JVM 하나와 그 관측 결과. Collected가 nil이면 체인을 보지 못했다(Err가 사유).
type Member struct {
	JVM       JVMProc
	Collected *Collected
	Err       error
}

// variantInput — 변형 키의 입력(결정 C). 필드 순서가 고정된 구조로 직렬화한다. 체인을 보지 못했으면 null이고,
// 빈 체인(`[]`)과 다른 바이트다.
//
// v0.29.0(pqcota#12)부터 **변형에 싣는 값 전부**가 키에 들어간다: JDK 두 출처(실행 중 JVM, release 파일)와 프로바이더
// 구조 전체(이름·판·판을 읽은 방법·클래스·서비스를 봤는지·PQC 서비스). 그래야 한 변형 안의 JVM이 싣는 값이 모두 같아
// 변형 하나에 값 하나로 손실이 없다. 이름 체인만 넣던 v0.28.0까지는 판이 다른 JVM이 한 변형으로 합쳐졌다. 그 결과
// 같은 이름 체인을 정적 폴백과 attach가 각각 본 JVM은 이제 두 변형이다(판·서비스를 봤는지가 다르다).
type variantInput struct {
	JavaHome           string `json:"java_home"`
	SecurityProperties struct {
		Set   bool   `json:"set"`
		Value string `json:"value"`
	} `json:"security_properties"`
	JdkRuntime *JDK             `json:"jdk_runtime"`
	JdkRelease *JDK             `json:"jdk_release"`
	Providers  *[]providerEntry `json:"providers"`
}

// providerEntry — 변형 키와 `pqcota:jca.instances`의 프로바이더 하나(계약의 JcaProvider). PQC 서비스는 정렬한다.
type providerEntry struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	VersionMethod string   `json:"versionMethod"`
	ClassName     string   `json:"className"`
	ServicesSeen  bool     `json:"servicesSeen"`
	PqcServices   []string `json:"pqcServices"`
}

func variantOf(m Member) (key string, in variantInput) {
	l := parseLaunch(m.JVM.Cmdline)
	in.JavaHome = m.JVM.JavaHome
	in.SecurityProperties.Set, in.SecurityProperties.Value = l.secPropsSet, l.secProps
	in.JdkRelease = m.JVM.Release
	if m.Collected != nil {
		in.JdkRuntime = m.Collected.Runtime
		ps := make([]providerEntry, 0, len(m.Collected.Providers))
		for _, p := range m.Collected.Providers {
			svc := append([]string{}, p.PQCServices...)
			sort.Strings(svc)
			if !p.ServicesSeen {
				svc = []string{}
			}
			ps = append(ps, providerEntry{p.Name, p.Version, p.VersionMethod, p.ClassName, p.ServicesSeen, svc})
		}
		in.Providers = &ps
	}
	return sha256Hex(mustJSON(in)), in
}

// mismatchNote — 출처 불일치 메모. 칸마다 실행 중 JVM 값과 release 값을 그대로 적는다.
func mismatchNote(key string, in variantInput) string {
	var parts []string
	for _, f := range jdkMismatch(in.JdkRuntime, in.JdkRelease) {
		switch f {
		case "version":
			parts = append(parts, fmt.Sprintf("java.version %s but %s/release says JAVA_VERSION %s", in.JdkRuntime.Version, in.JavaHome, in.JdkRelease.Version))
		case "runtime_version":
			parts = append(parts, fmt.Sprintf("java.runtime.version %s but %s/release says JAVA_RUNTIME_VERSION %s", in.JdkRuntime.RuntimeVersion, in.JavaHome, in.JdkRelease.RuntimeVersion))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("%s: running JVM reports %s (the JDK at that path may have been replaced after the JVM started)", key, strings.Join(parts, "; "))
}

// jdkMismatch — 두 출처에 모두 값이 있는데 다른 판 칸. 공급자 칸은 비교하지 않는다 — 같은 JDK에서도 문자열이 다른
// 배포판이 있다(J0: Temurin 8은 release가 "Eclipse Adoptium", 실행 중 JVM이 "Temurin"). 판 칸이 다를 때 원인은
// 단정하지 않는다. JVM 기동 뒤 그 경로의 JDK가 바뀌었을 수 있다.
func jdkMismatch(runtime, release *JDK) []string {
	if runtime == nil || release == nil {
		return nil
	}
	var out []string
	if runtime.Version != "" && release.Version != "" && runtime.Version != release.Version {
		out = append(out, "version")
	}
	if runtime.RuntimeVersion != "" && release.RuntimeVersion != "" && runtime.RuntimeVersion != release.RuntimeVersion {
		out = append(out, "runtime_version")
	}
	return out
}

func modeOf(m Member) string {
	switch {
	case m.Collected == nil:
		return ""
	case m.Collected.Degraded:
		return "static"
	default:
		return "dynamic"
	}
}

// Deployment — 배포본 하나와 그 JVM들.
type Deployment struct {
	Key, Kind string
	Members   []Member
	// Scope — 관측 범위(계약의 JcaAxes.observation_scope). 비면 찾은 JVM 전부, ScopeSelectedPID면 지정한 JVM만.
	Scope string
}

// ScopeSelectedPID — 수집기가 지정한 JVM만 관측했다(pqcota-jvmscan --pid).
const ScopeSelectedPID = "selected-pid"

// errNotSelected — 같은 배포본에서 찾았지만 --pid로 고르지 않아 관측하지 않은 JVM.
type errNotSelected struct{ pid int }

func (e errNotSelected) Error() string {
	return fmt.Sprintf("found in this deployment but not observed: only pid %d was selected (--pid)", e.pid)
}

// SelectPID — 지정한 PID 하나만 관측했을 때의 배포본. 정찰로 찾은 같은 배포본의 다른 JVM을 **체인 없는 변형으로**
// 남기고 관측 범위를 표시한다. 그러지 않으면 여러 JVM이 도는 서비스가 count=1로 보이고, 그 한 JVM의 체인이 배포본
// 전체의 before처럼 기록될 수 있다.
func SelectPID(d Deployment, found []JVMProc, pid int) Deployment {
	d.Scope = ScopeSelectedPID
	for _, j := range found {
		if j.PID == pid {
			continue
		}
		if k, kd := DeploymentKey(j); k == d.Key && kd == d.Kind {
			d.Members = append(d.Members, Member{JVM: j, Err: errNotSelected{pid}})
		}
	}
	return d
}

// GroupDeployments — 멤버를 (종류, 키)로 묶는다. 결과는 (종류, 키) 순이다. 입력 순서와 무관하다.
func GroupDeployments(members []Member) []Deployment {
	idx := map[[2]string]int{}
	var out []Deployment
	for _, m := range members {
		k, kd := DeploymentKey(m.JVM)
		id := [2]string{kd, k}
		i, ok := idx[id]
		if !ok {
			i = len(out)
			idx[id] = i
			out = append(out, Deployment{Key: k, Kind: kd})
		}
		out[i].Members = append(out[i].Members, m)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Kind != out[b].Kind {
			return out[a].Kind < out[b].Kind
		}
		return out[a].Key < out[b].Key
	})
	return out
}

// instanceProp — `pqcota:jca.instances`의 원소(계약 README의 속성 표와 같은 이름).
type instanceProp struct {
	VariantKey         string `json:"variantKey"`
	JavaHome           string `json:"javaHome"`
	SecurityProperties struct {
		Set   bool   `json:"set"`
		Value string `json:"value"`
	} `json:"securityProperties"`
	ChainObserved bool        `json:"chainObserved"`
	ProviderSet   []string    `json:"providerSet,omitempty"`
	PqcServices   string      `json:"pqcServices,omitempty"`
	ModeCounts    []modeCount `json:"modeCounts"`
	Count         uint32      `json:"count"`
	// v0.29.0(pqcota#12). 옛 인벤토리는 모르는 칸이라 버린다. 없음(nil)과 빈 값은 다르다.
	JdkRuntime  *JDK            `json:"jdkRuntime,omitempty"`
	JdkRelease  *JDK            `json:"jdkRelease,omitempty"`
	JdkMismatch []string        `json:"jdkMismatch,omitempty"`
	Providers   []providerEntry `json:"providers,omitempty"`
}

type modeCount struct {
	Mode  string `json:"mode"`
	Count uint32 `json:"count"`
}

var modeOrder = map[string]int{"": 0, "static": 1, "dynamic": 2, "explicit": 3} // 계약 열거값 순

// servicesOf — 변형의 provider마다 본 PQC 서비스. 같은 변형에 정적 폴백(서비스를 못 봄)과 런타임 관측이 섞이면,
// 본 쪽의 목록을 쓴다. 여럿이 봤으면 합친다. 아무도 못 본 provider는 적지 않는다(「안 봤다」와 「없다」는 다르다).
func servicesOf(ms []Member) string {
	seen := map[string]map[string]bool{}
	var order []string
	for _, m := range ms {
		if m.Collected == nil {
			continue
		}
		for _, p := range m.Collected.Providers {
			if !p.ServicesSeen {
				continue
			}
			if seen[p.Name] == nil {
				seen[p.Name] = map[string]bool{}
				order = append(order, p.Name)
			}
			for _, a := range p.PQCServices {
				seen[p.Name][a] = true
			}
		}
	}
	sort.Strings(order)
	var parts []string
	for _, name := range order {
		var algs []string
		for a := range seen[name] {
			algs = append(algs, a)
		}
		sort.Strings(algs)
		parts = append(parts, name+"="+strings.Join(algs, "|"))
	}
	return strings.Join(parts, ",")
}

// rawMember — 원본(raw_capture)의 한 항목. PID는 넣지 않는다(재시작마다 바뀐다).
type rawMember struct {
	VariantKey string `json:"variant_key"`
	Mode       string `json:"mode"`
	Raw        string `json:"raw,omitempty"`
	Error      string `json:"error,omitempty"`
}

// RawFormatDeployment — 배포본 결과의 raw_capture 형식. 멤버마다 사이드카 원문을 변형 키·모드와 함께 싣는다.
const RawFormatDeployment = "jvm-collector/deployment-v1"

// BuildDeploymentResult — 배포본 하나를 결과 하나로. 멤버를 모두 관측하지 못했으면 지금처럼 갭 결과다
// (finding을 만들지 않는다). 일부만 못 봤으면 finding을 내고 그 JVM을 체인 없는 변형으로 싣는다.
func BuildDeploymentResult(node string, d Deployment) *discoveryv1.CollectionResult {
	return buildDeployment(node, d, "jca-provider-chain@")
}

// BuildLauncherDefaultResult — 도는 JVM을 보지 않고 런처를 띄워 본 체인(프로브 경로). 실행 중 앱이 아니므로
// 배포본과 섞지 않는다: 이름은 `jca-launcher-default@<키>`, 종류는 launcher-default다.
func BuildLauncherDefaultResult(node, key string, c Collected) *discoveryv1.CollectionResult {
	return BuildLauncherDefaultResultWithRelease(node, key, nil, c)
}

// BuildLauncherDefaultResultWithRelease — 런처 JDK의 release 파일(ReadRelease(0, 키))까지 싣는다. nil이면 읽지 못한 것이다.
func BuildLauncherDefaultResultWithRelease(node, key string, release *JDK, c Collected) *discoveryv1.CollectionResult {
	return buildDeployment(node, Deployment{Key: key, Kind: KindLauncherDefault,
		Members: []Member{{JVM: JVMProc{JavaHome: key, Release: release}, Collected: &c}}}, "jca-launcher-default@")
}

func buildDeployment(node string, d Deployment, prefix string) *discoveryv1.CollectionResult {
	type entry struct {
		key string
		in  variantInput
		m   Member
	}
	var es []entry
	attached, static, unobserved := 0, 0, 0
	var reasons, notes []string
	for _, m := range d.Members {
		k, in := variantOf(m)
		es = append(es, entry{k, in, m})
		switch modeOf(m) {
		case "":
			unobserved++
			if m.Err != nil {
				reasons = append(reasons, m.Err.Error())
			}
		case "static":
			static++
			if m.Collected.Note != "" {
				notes = append(notes, m.Collected.Note)
			}
		default:
			attached++
		}
	}
	if attached+static == 0 {
		sort.Strings(reasons)
		return GapResult(node, d.Key, fmt.Sprintf("%d JVM(s) of this deployment were found but could not be observed: %s",
			len(d.Members), strings.Join(dedup(reasons), "; ")))
	}
	sort.Slice(es, func(a, b int) bool {
		if es[a].key != es[b].key {
			return es[a].key < es[b].key
		}
		return modeOrder[modeOf(es[a].m)] < modeOrder[modeOf(es[b].m)]
	})

	// 변형마다 묶는다.
	var insts []instanceProp
	var raws []rawMember
	for i := 0; i < len(es); {
		j := i
		var group []Member
		counts := map[string]uint32{}
		for ; j < len(es) && es[j].key == es[i].key; j++ {
			group = append(group, es[j].m)
			counts[modeOf(es[j].m)]++
			rm := rawMember{VariantKey: es[j].key, Mode: modeOf(es[j].m)}
			if es[j].m.Collected != nil {
				rm.Raw = es[j].m.Collected.Raw
			} else if es[j].m.Err != nil {
				rm.Error = es[j].m.Err.Error()
			}
			raws = append(raws, rm)
		}
		in := es[i].in
		p := instanceProp{VariantKey: es[i].key, JavaHome: in.JavaHome, ChainObserved: in.Providers != nil,
			PqcServices: servicesOf(group), Count: uint32(len(group)),
			JdkRuntime: in.JdkRuntime, JdkRelease: in.JdkRelease, JdkMismatch: jdkMismatch(in.JdkRuntime, in.JdkRelease)}
		p.SecurityProperties.Set, p.SecurityProperties.Value = in.SecurityProperties.Set, in.SecurityProperties.Value
		if in.Providers != nil {
			p.Providers = *in.Providers
			p.ProviderSet = make([]string, 0, len(p.Providers))
			for _, pe := range p.Providers {
				p.ProviderSet = append(p.ProviderSet, pe.Name)
			}
		}
		var modes []string
		for m := range counts {
			modes = append(modes, m)
		}
		sort.Slice(modes, func(a, b int) bool { return modeOrder[modes[a]] < modeOrder[modes[b]] })
		for _, m := range modes {
			p.ModeCounts = append(p.ModeCounts, modeCount{m, counts[m]})
		}
		insts = append(insts, p)
		i = j
	}
	sort.Slice(raws, func(a, b int) bool {
		if raws[a].VariantKey != raws[b].VariantKey {
			return raws[a].VariantKey < raws[b].VariantKey
		}
		if raws[a].Mode != raws[b].Mode {
			return modeOrder[raws[a].Mode] < modeOrder[raws[b].Mode]
		}
		return raws[a].Raw+raws[a].Error < raws[b].Raw+raws[b].Error
	})

	// finding 수준의 속성. 체인은 모든 변형을 관측했고 하나일 때만 싣는다(코어도 같은 규칙으로 정한다).
	chains := map[string]bool{}
	for _, p := range insts {
		if p.ChainObserved {
			chains[mustJSON(p.ProviderSet)] = true
		}
	}
	providerSet, services := "", ""
	if unobserved == 0 && len(chains) == 1 {
		providerSet = strings.Join(insts[0].ProviderSet, ",")
		// 이름 체인이 하나여도 변형마다 서비스가 다를 수 있다(v0.29.0부터 서비스를 봤는지가 변형을 가른다). 모두 같을 때만 싣는다.
		services = insts[0].PqcServices
		for _, p := range insts[1:] {
			if p.PqcServices != services {
				services = ""
				break
			}
		}
	}
	mode := ""
	switch {
	case attached > 0 && static == 0 && unobserved == 0:
		mode = "dynamic"
	case static > 0 && attached == 0 && unobserved == 0:
		mode = "static"
	}

	dm, dmStr := commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION, "runtime-introspection"
	var covered, missing []commonv1.CollectionLayer
	if attached > 0 {
		covered = []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_JVM_INTROSPECTION}
	} else {
		dm, dmStr = commonv1.DetectionMethod_DETECTION_METHOD_ARTIFACT, "artifact"
	}
	if static > 0 || unobserved > 0 {
		missing = []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_JVM_INTROSPECTION}
	}
	var note string
	if static > 0 || unobserved > 0 || len(d.Members) > 1 || d.Scope != "" {
		note = fmt.Sprintf("%s: %d JVM(s) — attached %d, static java.security path %d, not observed %d", d.Key, len(d.Members), attached, static, unobserved)
		if static > 0 {
			if ns := dedup(notes); len(ns) > 0 {
				note += " (static: " + strings.Join(ns, "; ") + ")"
			} else {
				note += " (static: attach unavailable — dynamic registrations are a blind spot)"
			}
		}
		if d.Scope == ScopeSelectedPID {
			note += " (only the JVM selected with --pid was observed)"
		}
		if unobserved > 0 && len(reasons) > 0 {
			sort.Strings(reasons)
			note += " (not observed: " + strings.Join(dedup(reasons), "; ") + ")"
		}
	}
	// 두 JDK 출처가 다른 JVM(계획 §3.1). 원인은 확정하지 않는다 — JDK 교체는 가능성의 하나다.
	var mm []string
	for _, e := range es {
		if s := mismatchNote(d.Key, e.in); s != "" {
			mm = append(mm, s)
		}
	}
	sort.Strings(mm)
	if mm = dedup(mm); len(mm) > 0 {
		if note != "" {
			note += "; "
		}
		note += strings.Join(mm, "; ")
	}

	props := []prop{
		{"pqcota:crypto_runtime", "jca"},
		{"pqcota:detection_method", dmStr},
		{"pqcota:jca.app_key_kind", d.Kind},
		{"pqcota:jca.instances", mustJSON(insts)},
	}
	if d.Scope != "" {
		props = append(props, prop{"pqcota:jca.observation_scope", d.Scope})
	}
	if providerSet != "" {
		props = append(props, prop{"pqcota:jca.provider_set", providerSet})
	}
	if mode != "" {
		props = append(props, prop{"pqcota:jca.registration_mode", mode})
	}
	if services != "" {
		props = append(props, prop{"pqcota:jca.pqc_services", services})
	}
	props = append(props, prop{"pqcota:app_keys", d.Key})

	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{
			CollectorId:      "jvm-collector",
			CollectorVersion: CollectorVersion,
			DetectionMethod:  dm,
			CollectedAt:      timestamppb.New(now()),
			TargetNodeId:     node,
			CollectorLicense: "Apache-2.0",
		},
		RawCapture:           []byte(mustJSON(raws)),
		RawFormat:            RawFormatDeployment,
		CbomCyclonedx:        jcaDoc(prefix+d.Key, props),
		CyclonedxSpecVersion: "1.6",
		Completeness:         &commonv1.Completeness{LayersCovered: covered, LayersMissing: missing, Note: note},
	}
}

type prop struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func jcaDoc(name string, props []prop) []byte {
	type comp struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		Properties []prop `json:"properties,omitempty"`
	}
	b, _ := json.Marshal(struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []comp `json:"components"`
	}{"CycloneDX", "1.6", []comp{{"cryptographic-asset", name, props}}})
	return b
}

func dedup(ss []string) []string {
	var out []string
	for i, s := range ss {
		if i == 0 || s != ss[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // 이 패키지가 만든 구조만 넘긴다
	}
	return string(b)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// LauncherHome — 프로브에 쓴 java의 JAVA_HOME. 못 짚으면 그 java 경로다.
func LauncherHome(javaBin string) string {
	p := javaBin
	if !filepath.IsAbs(p) { // PATH의 java
		if lp, err := exec.LookPath(p); err == nil {
			p = lp
		}
	}
	if rp, err := filepath.EvalSymlinks(p); err == nil {
		p = rp
	}
	if h := deriveJavaHome(p, ""); h != "" {
		return h
	}
	return p
}

// Package classifier 在 analyzer 的单步语义之上处理“部分有序”事件。
//
// 传输（dup-send）与承接（dup-accept）、以及与其它无依赖事件之间可能有
// 多个合法先后顺序。本包不猜顺序，而是：
//
//   - 穷尽探索所有满足偏序的合法线性化（DFS 完整枚举、不去重，仅统计不同
//     机器状态数并设规模上限，避免组合爆炸失控）；
//   - 据此给出三分类：必然违规 / 必然安全 / 存在反例顺序；
//   - 用带状态去重的 BFS 找一条最短的可重放证据（合法全序的最短违规
//     前缀，或一条完整的安全线性化）。
//
// 它与 oracle 的区别：classifier 面向实用规模，分类用显式栈 DFS、证据用
// BFS；oracle 是独立的朴素递归全排列枚举，只跑小夹具做差分交叉验证。
package classifier

import (
	"fmt"
	"sort"

	"example.invalid/local-fixture/analyzer"
	"example.invalid/local-fixture/model"
)

// Outcome 是三分类结论。
type Outcome uint8

const (
	OutcomeUnknown Outcome = iota
	// OutcomeAlwaysViolation 必然违规：每条合法顺序都出现提权。
	OutcomeAlwaysViolation
	// OutcomeAlwaysSafe 必然安全：没有任何合法顺序能产生提权。
	OutcomeAlwaysSafe
	// OutcomeCounterexample 存在反例顺序：部分顺序违规、部分顺序安全。
	OutcomeCounterexample
)

func (o Outcome) String() string {
	switch o {
	case OutcomeAlwaysViolation:
		return "必然违规"
	case OutcomeAlwaysSafe:
		return "必然安全"
	case OutcomeCounterexample:
		return "存在反例顺序"
	default:
		return "未知"
	}
}

// DefaultStateCap 是单次分类允许探索的不同机器状态上限。
const DefaultStateCap = 20000

// Evidence 是一条可重放证据。
type Evidence struct {
	// Order 是满足偏序的事件 ID 序列；违规证据取最短违规前缀，
	// 安全证据是一条完整合法线性化。
	Order []model.EventID
	// Complete 为 true 表示 Order 是完整线性化；false 表示只是前缀，
	// 但前缀本身已是一条合法、可独立重放的序列。
	Complete bool
	// Escalation 为 true 表示该证据重放出提权缺陷。
	Escalation bool
	// Defects 是重放该证据观察到的缺陷。
	Defects []analyzer.Defect
}

// Verdict 是分类结果。
type Verdict struct {
	Scenario         string
	Outcome          Outcome
	StateCapHit      bool // 触及状态上限，结论可能不完整
	Explored         int  // 探索到的不同机器状态数
	Linearizations   int  // 去重前枚举到的完整合法线性化数（可能很大，封顶统计）
	EscalationOrders int  // 出现提权的完整线性化数
	SafeOrders       int  // 未出现提权的完整线性化数
	// CommonDefects 是在“所有”完整线性化里都出现的缺陷（必然缺陷）。
	CommonDefects []analyzer.Defect
	Violation     *Evidence // 最短违规证据（若存在违规顺序）
	Safe          *Evidence // 最短安全线性化（若存在安全顺序）
}

type explorer struct {
	sc     *model.Scenario
	events map[model.EventID]*model.Event
	adj    map[model.EventID][]model.EventID
	indeg  map[model.EventID]int
	cap    int
}

func newExplorer(sc *model.Scenario, cap int) (*explorer, error) {
	adj, _, err := sc.Precedence()
	if err != nil {
		return nil, err
	}
	ev := map[model.EventID]*model.Event{}
	indeg := map[model.EventID]int{}
	for i := range sc.Events {
		e := &sc.Events[i]
		ev[e.ID] = e
		indeg[e.ID] = 0
	}
	for from, tos := range adj {
		for _, to := range tos {
			indeg[to]++
			_ = from
		}
	}
	return &explorer{sc: sc, events: ev, adj: adj, indeg: indeg, cap: cap}, nil
}

// ready 返回当前可触发事件，按 ID 排序保证探索确定可复现。
func (x *explorer) ready(remaining map[model.EventID]int) []model.EventID {
	var out []model.EventID
	for id, d := range remaining {
		if d == 0 {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// cloneIndeg 复制入度表。
func cloneIndeg(in map[model.EventID]int) map[model.EventID]int {
	out := make(map[model.EventID]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type terminalSummary struct {
	hasEscalation bool
	defects       []analyzer.Defect
}

// defectKey 给缺陷一个稳定键，用于求所有终端共有的必然缺陷。
func defectKey(d analyzer.Defect) string {
	return string(d.EventID) + ":" + d.Kind.String()
}

// Classify 对场景做三分类并求最短证据。
func Classify(sc *model.Scenario) (*Verdict, error) {
	return ClassifyWithCap(sc, DefaultStateCap)
}

// ClassifyWithCap 与 Classify 相同，但允许指定状态探索上限。
func ClassifyWithCap(sc *model.Scenario, cap int) (*Verdict, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	x, err := newExplorer(sc, cap)
	if err != nil {
		return nil, err
	}
	v := &Verdict{Scenario: sc.Name}

	// 终端状态指纹 -> 摘要，用来判断“是否每条顺序都违规”以及求必然缺陷。
	terminals := map[string]terminalSummary{}
	// distinctStates 统计穷尽过程中出现过的不同机器状态（含中间态）。
	distinctStates := map[string]bool{}
	type frame struct {
		machine   *analyzer.Machine
		indeg     map[model.EventID]int
		remaining int
	}
	stack := []frame{{machine: analyzer.NewMachine(sc), indeg: cloneIndeg(x.indeg), remaining: len(sc.Events)}}
	capHit := false

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		distinctStates[top.machine.Fingerprint()] = true
		if len(distinctStates) > x.cap {
			capHit = true
			break
		}
		if top.remaining == 0 {
			top.machine.AuditPathIndependence()
			rep := top.machine.Snapshot()
			v.Linearizations++
			if rep.HasEscalation {
				v.EscalationOrders++
			} else {
				v.SafeOrders++
			}
			fp := top.machine.Fingerprint()
			if _, ok := terminals[fp]; !ok {
				terminals[fp] = terminalSummary{hasEscalation: rep.HasEscalation, defects: rep.Defects}
			}
			continue
		}
		for _, id := range x.ready(top.indeg) {
			nm := top.machine.Clone()
			nm.Step(x.events[id])
			ni := cloneIndeg(top.indeg)
			ni[id] = -1 // 标记已消费，避免再次被 ready 选中
			for _, to := range x.adj[id] {
				ni[to]--
			}
			stack = append(stack, frame{machine: nm, indeg: ni, remaining: top.remaining - 1})
		}
	}
	v.Explored = len(distinctStates)
	v.StateCapHit = capHit

	// 汇总终端：是否存在安全/违规终端，以及所有终端共有的缺陷。
	anySafe, anyViol := false, false
	var common map[string]analyzer.Defect
	for _, t := range terminals {
		if t.hasEscalation {
			anyViol = true
		} else {
			anySafe = true
		}
		set := map[string]analyzer.Defect{}
		for _, d := range t.defects {
			set[defectKey(d)] = d
		}
		if common == nil {
			common = set
		} else {
			for k := range common {
				if _, ok := set[k]; !ok {
					delete(common, k)
				}
			}
		}
	}
	if common != nil {
		keys := make([]string, 0, len(common))
		for k := range common {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v.CommonDefects = append(v.CommonDefects, common[k])
		}
	}

	switch {
	case anyViol && anySafe:
		v.Outcome = OutcomeCounterexample
	case anyViol:
		v.Outcome = OutcomeAlwaysViolation
	case anySafe:
		v.Outcome = OutcomeAlwaysSafe
	default:
		v.Outcome = OutcomeUnknown
	}

	// 最短证据：分别 BFS 找违规与安全的最短可重放序列。
	if anyViol {
		v.Violation = x.shortest(true)
	}
	if anySafe {
		v.Safe = x.shortest(false)
	}
	return v, nil
}

// shortest 用 BFS 在合法线性化空间里找最短证据。
// wantEscalation=true 找首次出现提权的最短前缀；false 找一条完整安全线性化。
func (x *explorer) shortest(wantEscalation bool) *Evidence {
	type bfsNode struct {
		machine *analyzer.Machine
		indeg   map[model.EventID]int
		path    []model.EventID
		left    int
	}
	seen := map[string]bool{}
	root := bfsNode{machine: analyzer.NewMachine(x.sc), indeg: cloneIndeg(x.indeg), left: len(x.sc.Events)}
	queue := []bfsNode{root}
	seen[root.machine.Fingerprint()] = true

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		if wantEscalation {
			// 提权一旦发生即达成目标：当前路径就是最短违规前缀。
			if cur.machine.HasEscalation() {
				return buildEvidence(cur.machine, cur.path, false)
			}
		} else if cur.left == 0 {
			cur.machine.AuditPathIndependence()
			if !cur.machine.HasEscalation() {
				return buildEvidence(cur.machine, cur.path, true)
			}
			continue
		}

		for _, id := range x.ready(cur.indeg) {
			nm := cur.machine.Clone()
			nm.Step(x.events[id])
			ni := cloneIndeg(cur.indeg)
			ni[id] = -1
			for _, to := range x.adj[id] {
				ni[to]--
			}
			npath := append(append([]model.EventID{}, cur.path...), id)
			next := bfsNode{machine: nm, indeg: ni, path: npath, left: cur.left - 1}
			fp := nm.Fingerprint()
			if seen[fp] {
				continue
			}
			seen[fp] = true
			queue = append(queue, next)
		}
	}
	return nil
}

// buildEvidence 从终止/达成状态构造可重放证据。
func buildEvidence(m *analyzer.Machine, path []model.EventID, complete bool) *Evidence {
	snap := m.Snapshot()
	return &Evidence{
		Order:      append([]model.EventID{}, path...),
		Complete:   complete,
		Escalation: snap.HasEscalation,
		Defects:    append([]analyzer.Defect{}, snap.Defects...),
	}
}

// RenderOrder 把事件 ID 序列渲染成带类型的可重读序列，供报告与回放。
func RenderOrder(sc *model.Scenario, order []model.EventID) string {
	idx := map[model.EventID]*model.Event{}
	for i := range sc.Events {
		idx[sc.Events[i].ID] = &sc.Events[i]
	}
	var b []byte
	for i, id := range order {
		e := idx[id]
		if e == nil {
			b = append(b, []byte(fmt.Sprintf("%d. %s(?)", i+1, id))...)
			continue
		}
		b = append(b, []byte(fmt.Sprintf("%d. %s[%s]", i+1, id, e.Kind))...)
		if i < len(order)-1 {
			b = append(b, ' ', '-', '>', ' ')
		}
	}
	return string(b)
}

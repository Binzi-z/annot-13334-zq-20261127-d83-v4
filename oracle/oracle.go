// Package oracle 是一个刻意“独立实现”的朴素全枚举小模型。
//
// 它不使用 classifier 的显式栈/指纹/BFS，而用最直白的递归回溯枚举
// 满足偏序的每一条合法全序，并对每条全序直接调用 analyzer.Replay。
// 用途只有一个：在小规模夹具上与 classifier 的三分类、提权/安全顺序数、
// 最短证据长度做差分交叉验证——两套独立控制流若结论一致，可信度更高。
//
// 它不追求性能，事件数一多会组合爆炸，因此仅限测试与小夹具调用。
package oracle

import (
	"sort"

	"example.invalid/local-fixture/analyzer"
	"example.invalid/local-fixture/model"
)

// OrderResult 是一条合法全序的重放结果。
type OrderResult struct {
	Order         []model.EventID
	HasEscalation bool
	Defects       []analyzer.Defect
	Peak          map[model.ObjectID]int
}

// Report 是全枚举结果。
type Report struct {
	Linearizations  int
	EscalationCount int
	SafeCount       int
	Orders          []OrderResult
	// MinViolationLen 是最短违规顺序的长度（找不到为 -1）。
	MinViolationLen int
	// MinSafeLen 是最短安全顺序的长度（找不到为 -1）。
	MinSafeLen int
	// AnyEscalation / AnySafe 标记两类顺序是否存在。
	AnyEscalation bool
	AnySafe       bool
}

type enumerator struct {
	sc    *model.Scenario
	evmap map[model.EventID]*model.Event
	succ  map[model.EventID][]model.EventID
	rep   *Report
	limit int
}

// Enumerate 枚举全部合法线性化并逐条重放。limit<=0 表示不限制顺序数。
func Enumerate(sc *model.Scenario, limit int) (*Report, error) {
	if err := sc.Validate(); err != nil {
		return nil, err
	}
	succ, _, err := sc.Precedence()
	if err != nil {
		return nil, err
	}
	evmap := map[model.EventID]*model.Event{}
	for i := range sc.Events {
		evmap[sc.Events[i].ID] = &sc.Events[i]
	}
	// 入度由偏序邻接表重建。
	indeg := map[model.EventID]int{}
	for id := range evmap {
		indeg[id] = 0
	}
	for _, tos := range succ {
		for _, to := range tos {
			indeg[to]++
		}
	}
	e := &enumerator{
		sc: sc, evmap: evmap, succ: succ,
		rep:   &Report{MinViolationLen: -1, MinSafeLen: -1},
		limit: limit,
	}
	e.backtrack(indeg, nil, make(map[model.EventID]bool))
	return e.rep, nil
}

// backtrack 用递归 Kahn 回溯枚举所有合法全序。
func (e *enumerator) backtrack(indeg map[model.EventID]int, prefix []model.EventID, used map[model.EventID]bool) {
	if e.limit > 0 && e.rep.Linearizations >= e.limit {
		return
	}
	// 收集所有入度为 0 且未使用的事件作为候选。
	var candidates []model.EventID
	for id := range e.evmap {
		if !used[id] && indeg[id] == 0 {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		// 一条完整全序：直接交给确定性重放器。
		order := append([]model.EventID{}, prefix...)
		r := analyzer.Replay(e.sc, order)
		res := OrderResult{
			Order:         order,
			HasEscalation: r.HasEscalation,
			Defects:       append([]analyzer.Defect{}, r.Defects...),
			Peak:          r.Peak,
		}
		e.rep.Orders = append(e.rep.Orders, res)
		e.rep.Linearizations++
		n := len(order)
		if r.HasEscalation {
			e.rep.EscalationCount++
			e.rep.AnyEscalation = true
			if e.rep.MinViolationLen < 0 || n < e.rep.MinViolationLen {
				e.rep.MinViolationLen = n
			}
		} else {
			e.rep.SafeCount++
			e.rep.AnySafe = true
			if e.rep.MinSafeLen < 0 || n < e.rep.MinSafeLen {
				e.rep.MinSafeLen = n
			}
		}
		return
	}
	// 固定候选顺序，保证枚举确定可复现（与 classifier 的排序相互独立）。
	sort.Slice(candidates, func(i, j int) bool { return candidates[i] < candidates[j] })
	for _, c := range candidates {
		// 复制入度表与 used 集合，分支之间互不污染。
		ni := make(map[model.EventID]int, len(indeg))
		for k, v := range indeg {
			ni[k] = v
		}
		nu := make(map[model.EventID]bool, len(used)+1)
		for k, v := range used {
			nu[k] = v
		}
		nu[c] = true
		ni[c] = -1
		for _, to := range e.succ[c] {
			ni[to]--
		}
		e.backtrack(ni, append(prefix, c), nu)
		if e.limit > 0 && e.rep.Linearizations >= e.limit {
			return
		}
	}
}

// Outcome 把枚举结果折叠成三分类，返回值与 classifier.Outcome 同语义。
// 0=未知 1=必然违规 2=必然安全 3=存在反例顺序。
func (r *Report) Outcome() int {
	switch {
	case r.AnyEscalation && r.AnySafe:
		return 3
	case r.AnyEscalation:
		return 1
	case r.AnySafe:
		return 2
	default:
		return 0
	}
}

// ShortestViolation 返回最短违规全序（不是前缀；oracle 只在完整顺序上判定）。
func (r *Report) ShortestViolation() []model.EventID {
	var best []model.EventID
	for _, o := range r.Orders {
		if !o.HasEscalation {
			continue
		}
		if best == nil || len(o.Order) < len(best) {
			best = append([]model.EventID{}, o.Order...)
		}
	}
	return best
}

// ShortestSafe 返回最短安全全序。
func (r *Report) ShortestSafe() []model.EventID {
	var best []model.EventID
	for _, o := range r.Orders {
		if o.HasEscalation {
			continue
		}
		if best == nil || len(o.Order) < len(best) {
			best = append([]model.EventID{}, o.Order...)
		}
	}
	return best
}

// MaxPeakAcrossOrders 返回每条顺序里各对象峰值的最大值（跨全序取上确界）。
func (r *Report) MaxPeakAcrossOrders() map[model.ObjectID]int {
	out := map[model.ObjectID]int{}
	for _, o := range r.Orders {
		for obj, p := range o.Peak {
			if p > out[obj] {
				out[obj] = p
			}
		}
	}
	return out
}

// Package engine 是分组增量引擎。
//
// 事件按“进程亲缘 + 复制移交”切成互不相连的进程组（见 model.Groups）。
// 不相干组之间没有共享状态，因此新事件到达时，只需重算它所属的组，
// 其它组的结论原样保留。引擎记录每次摄入重算了哪个组，并为每个组
// 保留“活动对象峰值”——该组重放期间任一合成对象同时被引用的最大数。
package engine

import (
	"fmt"
	"sort"

	"example.invalid/local-fixture/analyzer"
	"example.invalid/local-fixture/model"
)

// GroupResult 是单个进程组的重算结论。
type GroupResult struct {
	GroupID       int
	ProcRoot      model.ProcessID // 并查集根（稳定标识，可能随合并变化）
	Procs         []model.ProcessID
	Events        []model.EventID
	RecomputeCnt  int              // 该组被重算的次数
	LastReport    *analyzer.Report // 最近一次重放报告
	PeakPerObject map[model.ObjectID]int
	PeakLive      int // 单对象活动引用峰值的组内最大值
	HasEscalation bool
}

// BatchReport 是一次 IngestBatch 的结果。
type BatchReport struct {
	BatchIndex       int
	RecomputedGroups []int
	TotalGroups      int
}

// Engine 持有累积事件与各组缓存结论。
type Engine struct {
	objects []model.Object
	events  []model.Event
	groups  map[int]*GroupResult
	// eventGroup 记录每个事件当前归属的组。
	eventGroup map[model.EventID]int
	batches    int
}

// New 创建空引擎，objects 为整个会话的合成对象表。
func New(objects []model.Object) *Engine {
	return &Engine{
		objects:    append([]model.Object{}, objects...),
		groups:     map[int]*GroupResult{},
		eventGroup: map[model.EventID]int{},
	}
}

// Events 返回目前已摄入的事件数。
func (e *Engine) Events() int { return len(e.events) }

// Groups 返回组数。
func (e *Engine) Groups() int { return len(e.groups) }

// buildScenario 用当前全部事件与对象表拼出一个场景并做分组。
//
// 分组不直接复用 model.Groups（它按事件的 Proc 归属），而是按“事件触及
// 的全部进程”做并查集：这样一笔 dup 的发送端与承接端一定落在同一组，
// 子场景的 TID 配对始终完整，可独立通过 Validate 与拓扑。
func (e *Engine) buildScenario() (*model.Scenario, [][]model.EventID, map[model.ProcessID]int, error) {
	sc := &model.Scenario{Name: "incremental", Objects: e.objects, Events: e.events}
	if err := sc.Validate(); err != nil {
		return nil, nil, nil, err
	}
	groupEvents, procGroup := groupByConnectivity(e.events)
	return sc, groupEvents, procGroup, nil
}

// groupByConnectivity 按事件触及进程的连通关系把事件分组。
// 返回事件 ID 分组与 进程->组号 映射。
func groupByConnectivity(events []model.Event) ([][]model.EventID, map[model.ProcessID]int) {
	parent := map[model.ProcessID]model.ProcessID{}
	var find func(model.ProcessID) model.ProcessID
	find = func(p model.ProcessID) model.ProcessID {
		r, ok := parent[p]
		if !ok {
			parent[p] = p
			return p
		}
		if r != p {
			parent[p] = find(r)
		}
		return parent[p]
	}
	union := func(a, b model.ProcessID) {
		if a == "" || b == "" {
			return
		}
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[ra] = rb
		}
	}
	// 先按 TID 收集每笔复制的源/目标进程：它们出现在两个不同事件上，
	// 必须靠 TID 才能把发送端与承接端并到同一组。
	type dupEnds struct{ src, dst model.ProcessID }
	byTID := map[string]dupEnds{}
	for _, ev := range events {
		ps := procsOf(ev)
		for _, p := range ps {
			find(p)
		}
		// 同一事件触及的所有进程彼此连通（spawn/inherit 的父子等）。
		for i := 1; i < len(ps); i++ {
			union(ps[0], ps[i])
		}
		switch ev.Kind {
		case model.KindDupSend:
			d := byTID[ev.TID]
			d.src = ev.SrcProc
			byTID[ev.TID] = d
		case model.KindDupAccept:
			d := byTID[ev.TID]
			d.dst = ev.TargetProc
			byTID[ev.TID] = d
		}
	}
	// 复制移交把源进程与目标进程连通。
	for _, d := range byTID {
		union(d.src, d.dst)
	}

	rootIndex := map[model.ProcessID]int{}
	eventRoots := make([]model.ProcessID, len(events))
	for i, ev := range events {
		ps := procsOf(ev)
		var root model.ProcessID
		if len(ps) > 0 {
			root = find(ps[0])
		} else {
			// 没有任何进程的事件自成一组。
			root = model.ProcessID("__none__" + string(ev.ID))
			parent[root] = root
		}
		if _, ok := rootIndex[root]; !ok {
			rootIndex[root] = len(rootIndex)
		}
		eventRoots[i] = root
	}
	groups := make([][]model.EventID, len(rootIndex))
	for i, ev := range events {
		gid := rootIndex[eventRoots[i]]
		groups[gid] = append(groups[gid], ev.ID)
	}
	procGroup := map[model.ProcessID]int{}
	for p := range parent {
		if p == "" {
			continue
		}
		procGroup[p] = rootIndex[find(p)]
	}
	return groups, procGroup
}

// topoOrder 用 Kahn 算法给出确定性的合法全序，入度为 0 的候选按 ID 排序。
func topoOrder(sc *model.Scenario) ([]model.EventID, error) {
	adj, _, err := sc.Precedence()
	if err != nil {
		return nil, err
	}
	indeg := map[model.EventID]int{}
	alive := map[model.EventID]bool{}
	for i := range sc.Events {
		id := sc.Events[i].ID
		indeg[id] = 0
		alive[id] = true
	}
	for _, tos := range adj {
		for _, to := range tos {
			indeg[to]++
		}
	}
	var order []model.EventID
	for len(order) < len(sc.Events) {
		var ready []model.EventID
		for id := range alive {
			if indeg[id] == 0 {
				ready = append(ready, id)
			}
		}
		if len(ready) == 0 {
			return nil, fmt.Errorf("偏序存在环，无法拓扑")
		}
		sort.Slice(ready, func(i, j int) bool { return ready[i] < ready[j] })
		pick := ready[0]
		order = append(order, pick)
		delete(alive, pick)
		for _, to := range adj[pick] {
			indeg[to]--
		}
	}
	return order, nil
}

// IngestBatch 摄入一批事件，重算受影响的组，返回本次重算报告。
//
// 重算范围：新事件涉及的连通组。由于新的 spawn/dup 可能把两个旧组
// 合并，组身份以“重算后的并查集根 + 成员集合”为准；被合并的旧组
// 计入 RecomputedGroups，其缓存被新组取代。
func (e *Engine) IngestBatch(batch []model.Event) (*BatchReport, error) {
	e.batches++
	// 记录摄入前的事件集合，用于判断哪些事件是“新到”的。
	oldEvents := map[model.EventID]bool{}
	for _, ev := range e.events {
		oldEvents[ev.ID] = true
	}
	e.events = append(e.events, batch...)

	sc, groupEvents, procGroup, err := e.buildScenario()
	if err != nil {
		return nil, fmt.Errorf("第 %d 批摄入后场景非法: %w", e.batches, err)
	}

	// 找出新事件触及的进程，进而定位受影响组。
	touchedGroups := map[int]bool{}
	for _, ev := range batch {
		for _, p := range procsOf(ev) {
			if g, ok := procGroup[p]; ok {
				touchedGroups[g] = true
			}
		}
	}

	// 旧组缓存：按“成员进程集合”识别，组号在合并后可能改变。
	type sig struct{ key string }
	oldBySig := map[string]*GroupResult{}
	for _, gr := range e.groups {
		oldBySig[procSetKey(gr.Procs)] = gr
	}

	recomputed := []int{}
	newGroups := map[int]*GroupResult{}
	idx := map[model.EventID]*model.Event{}
	for i := range sc.Events {
		idx[sc.Events[i].ID] = &sc.Events[i]
	}

	for gid, evIDs := range groupEvents {
		// 该组涉及的进程集合。
		procSet := map[model.ProcessID]bool{}
		for _, id := range evIDs {
			ev := idx[id]
			for _, p := range procsOf(*ev) {
				procSet[p] = true
			}
		}
		procs := make([]model.ProcessID, 0, len(procSet))
		for p := range procSet {
			procs = append(procs, p)
		}
		sort.Slice(procs, func(i, j int) bool { return procs[i] < procs[j] })
		key := procSetKey(procs)
		old, existed := oldBySig[key]

		gr := &GroupResult{
			GroupID:       gid,
			Procs:         procs,
			Events:        append([]model.EventID{}, evIDs...),
			PeakPerObject: map[model.ObjectID]int{},
		}
		if existed {
			gr.RecomputeCnt = old.RecomputeCnt
		}

		// 只重算受影响组；未受影响组直接复用旧报告与峰值。
		if !touchedGroups[gid] && existed {
			gr.LastReport = old.LastReport
			gr.PeakPerObject = old.PeakPerObject
			gr.PeakLive = old.PeakLive
			gr.HasEscalation = old.HasEscalation
			gr.RecomputeCnt = old.RecomputeCnt
		} else {
			gr.RecomputeCnt++
			recomputed = append(recomputed, gid)
			sub := subScenario(e.objects, idx, evIDs)
			// 组内做确定性拓扑排序，得到一条满足偏序的合法全序；
			// 偏序的不确定性分类由 classifier 负责，这里取固定线性化。
			order, err := topoOrder(sub)
			if err != nil {
				return nil, fmt.Errorf("组 %d 拓扑失败: %w", gid, err)
			}
			rep := analyzer.Replay(sub, order)
			gr.LastReport = rep
			gr.HasEscalation = rep.HasEscalation
			for obj, p := range rep.Peak {
				gr.PeakPerObject[obj] = p
				if p > gr.PeakLive {
					gr.PeakLive = p
				}
			}
		}
		// 根进程取成员里字典序最小者，仅作稳定展示。
		gr.ProcRoot = procs[0]
		newGroups[gid] = gr
	}
	sort.Ints(recomputed)

	// 更新事件 -> 组映射。
	e.groups = newGroups
	e.eventGroup = map[model.EventID]int{}
	for gid, gr := range newGroups {
		for _, id := range gr.Events {
			e.eventGroup[id] = gid
		}
	}

	return &BatchReport{
		BatchIndex:       e.batches,
		RecomputedGroups: recomputed,
		TotalGroups:      len(newGroups),
	}, nil
}

// Result 取某组当前结论。
func (e *Engine) Result(groupID int) (*GroupResult, bool) {
	g, ok := e.groups[groupID]
	return g, ok
}

// AllResults 按组号返回全部组结论。
func (e *Engine) AllResults() []*GroupResult {
	ids := make([]int, 0, len(e.groups))
	for id := range e.groups {
		ids = append(ids, id)
	}
	sort.Ints(ids)
	out := make([]*GroupResult, 0, len(ids))
	for _, id := range ids {
		out = append(out, e.groups[id])
	}
	return out
}

// procsOf 列出一个事件触及的全部进程。
func procsOf(ev model.Event) []model.ProcessID {
	seen := map[model.ProcessID]bool{}
	add := func(p model.ProcessID) {
		if p != "" {
			seen[p] = true
		}
	}
	add(ev.Proc)
	add(ev.Child)
	add(ev.SrcProc)
	add(ev.TargetProc)
	out := make([]model.ProcessID, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// procSetKey 给进程集合一个稳定字符串键。
func procSetKey(procs []model.ProcessID) string {
	cp := append([]model.ProcessID{}, procs...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	key := ""
	for i, p := range cp {
		if i > 0 {
			key += "|"
		}
		key += string(p)
	}
	return key
}

// subScenario 从总事件表里抽出一组事件构成子场景。
func subScenario(objects []model.Object, idx map[model.EventID]*model.Event, ids []model.EventID) *model.Scenario {
	evs := make([]model.Event, 0, len(ids))
	for _, id := range ids {
		evs = append(evs, *idx[id])
	}
	return &model.Scenario{
		Name:    "group",
		Objects: append([]model.Object{}, objects...),
		Events:  evs,
	}
}

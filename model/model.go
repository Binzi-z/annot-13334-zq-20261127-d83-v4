// Package model 定义离线检查器的合成输入：进程、对象、句柄槽与事件。
//
// 这里的一切都是教学用合成数据：不打开任何真实系统句柄，也不依赖
// Windows syscall。身份被刻意拆成三层，避免把槽号当成对象身份：
//
//   - 槽号（Slot）：进程句柄表里的数值位置，关闭后可被复用；
//   - 槽代数（Gen）：同一槽位每复用一次加一代，旧句柄即使用旧槽号
//     也能与新句柄区分开；
//   - 对象身份（ObjectID）：合成对象的稳定标识，同号不同对象、
//     同位不同类型都靠它区分。
package model

import (
	"fmt"

	"example.invalid/local-fixture/mask"
)

// ProcessID 是合成进程的标识。
type ProcessID string

// ObjectID 是合成对象的稳定身份标识。
type ObjectID string

// EventID 是事件的唯一标识。
type EventID string

// Slot 是进程句柄表中的槽号（纯数值位置，可复用）。
type Slot uint32

// Gen 是槽代数：槽位每被重新占用一次加一；Gen==0 表示通配“当前代”。
type Gen uint32

// SlotKey 是 (槽号, 代数) 二元组。Gen==0 由重放器解释为该槽当前代数。
type SlotKey struct {
	Slot Slot
	Gen  Gen
}

// String 形如 "P1:h3#g2"。
func (k SlotKey) String() string {
	if k.Gen == 0 {
		return fmt.Sprintf("h%d", k.Slot)
	}
	return fmt.Sprintf("h%d#g%d", k.Slot, k.Gen)
}

// Object 是一个合成对象：身份 + 类别，权限上限由类别决定。
type Object struct {
	ID    ObjectID
	Class mask.Class
}

// EventKind 枚举教学事件类型。
type EventKind uint8

const (
	KindUnknown EventKind = iota
	// KindCreate 在某进程的某槽位创建指向某对象的第一代/新一代句柄。
	KindCreate
	// KindClose 关闭槽位（按代数校验），释放引用。
	KindClose
	// KindSpawn 建立父子进程生成关系。
	KindSpawn
	// KindSetFlag 设置某句柄当时的可继承标志。
	KindSetFlag
	// KindDupSend 复制移交的发送端：从源进程的源槽读出句柄。
	KindDupSend
	// KindDupAccept 复制移交的承接端：在目标进程槽位落句柄。
	KindDupAccept
	// KindInherit 子进程在 Spawn 时从父进程继承句柄。
	KindInherit
	// KindExit 进程退出，关闭其全部句柄（允许晚到）。
	KindExit
)

// String 返回事件类型的短名。
func (k EventKind) String() string {
	switch k {
	case KindCreate:
		return "create"
	case KindClose:
		return "close"
	case KindSpawn:
		return "spawn"
	case KindSetFlag:
		return "setflag"
	case KindDupSend:
		return "dup-send"
	case KindDupAccept:
		return "dup-accept"
	case KindInherit:
		return "inherit"
	case KindExit:
		return "exit"
	default:
		return "unknown"
	}
}

// Event 是一条教学事件。不同 Kind 使用不同字段，未用字段保持零值。
//
// 复制（Dup）的实际授权不在输入里声明，而由检查器按下式重算：
//
//	granted = cap(class) ∩ sourceGranted ∩ mapGeneric(class, requested)
//
// 继承（Inherit）额外要求父子关系与当时的可继承标志同时成立。
// 事件可以带 ClaimedGranted：这是“被审计方声称拿到的掩码”，检查器
// 重算允许上限后逐位核对，声称值超出上限即判提权违规。
type Event struct {
	ID    EventID
	Kind  EventKind
	Proc  ProcessID // 事件所属进程（spawn 里是父进程）
	Child ProcessID // spawn/inherit：子进程
	Slot  Slot      // 本进程槽位
	Gen   Gen       // 0 = 当前代通配
	Obj   ObjectID  // create/dup-accept/inherit：目标对象身份（可空作交叉校验）

	// 复制移交：发送端读源，承接端落目标。
	SrcProc ProcessID
	SrcSlot Slot
	SrcGen  Gen

	TargetProc ProcessID // dup-accept：承接进程
	TID        string    // 配对同一笔复制的发送端与承接端

	// 掩码与标志。
	Requested mask.Mask // 申请掩码（可含 generic 位）
	Claimed   mask.Mask // 被审计方声称的实际授权（0 表示未声明）

	Inherit *bool // setflag：置可继承(true)/不可继承(false)

	// After 是显式偏序边：本事件必须在这些事件之后发生。
	After []EventID
}

// Scenario 是一次检查的完整合成输入。
type Scenario struct {
	Name    string
	Objects []Object
	Events  []Event
}

// LookupObject 按身份取对象，找不到返回 false。
func (s *Scenario) LookupObject(id ObjectID) (Object, bool) {
	for _, o := range s.Objects {
		if o.ID == id {
			return o, true
		}
	}
	return Object{}, false
}

// indexEvent 建立事件 ID -> 事件的映射并校验 ID 唯一。
func (s *Scenario) indexEvent() (map[EventID]*Event, error) {
	m := make(map[EventID]*Event, len(s.Events))
	for i := range s.Events {
		e := &s.Events[i]
		if e.ID == "" {
			return nil, fmt.Errorf("事件 #%d 缺少 ID", i)
		}
		if _, dup := m[e.ID]; dup {
			return nil, fmt.Errorf("事件 ID 重复: %s", e.ID)
		}
		m[e.ID] = e
	}
	return m, nil
}

// Validate 做结构性自检：ID 唯一、偏序边可达、复制端配对完整。
func (s *Scenario) Validate() error {
	idx, err := s.indexEvent()
	if err != nil {
		return err
	}
	obj := make(map[ObjectID]bool, len(s.Objects))
	for _, o := range s.Objects {
		if o.ID == "" {
			return fmt.Errorf("存在缺少身份的对象")
		}
		if obj[o.ID] {
			return fmt.Errorf("对象 ID 重复: %s", o.ID)
		}
		obj[o.ID] = true
	}
	sends := map[string]bool{}
	accepts := map[string]bool{}
	for _, e := range s.Events {
		for _, a := range e.After {
			if _, ok := idx[a]; !ok {
				return fmt.Errorf("事件 %s 的偏序边指向未知事件 %s", e.ID, a)
			}
		}
		switch e.Kind {
		case KindDupSend:
			if e.TID == "" {
				return fmt.Errorf("dup-send %s 缺少 TID", e.ID)
			}
			if sends[e.TID] {
				return fmt.Errorf("TID 重复发送端: %s", e.TID)
			}
			sends[e.TID] = true
		case KindDupAccept:
			if e.TID == "" {
				return fmt.Errorf("dup-accept %s 缺少 TID", e.ID)
			}
			if accepts[e.TID] {
				return fmt.Errorf("TID 重复承接端: %s", e.TID)
			}
			accepts[e.TID] = true
		case KindSetFlag:
			if e.Inherit == nil {
				return fmt.Errorf("setflag %s 缺少 Inherit 标志", e.ID)
			}
		case KindUnknown:
			return fmt.Errorf("事件 %s 类型未知", e.ID)
		}
	}
	for t := range sends {
		if !accepts[t] {
			return fmt.Errorf("TID %s 有发送端无承接端", t)
		}
	}
	for t := range accepts {
		if !sends[t] {
			return fmt.Errorf("TID %s 有承接端无发送端", t)
		}
	}
	return nil
}

// Precedence 返回由显式 After 边与结构性约束构成的偏序邻接表。
//
// 结构性边：
//  1. 同一 TID 的 dup-send 必须先于 dup-accept（握手顺序）；
//  2. spawn 必须先于以其为父的 inherit（父子生成关系）；
//  3. 显式 After 边原样加入。
//
// 边的方向为“先 -> 后”。返回 second，其值为 true 表示该边是
// 输入显式给出的（After），false 表示结构推导边。
func (s *Scenario) Precedence() (map[EventID][]EventID, map[[2]EventID]bool, error) {
	idx, err := s.indexEvent()
	if err != nil {
		return nil, nil, err
	}
	adj := map[EventID][]EventID{}
	explicit := map[[2]EventID]bool{}
	add := func(from, to EventID) error {
		if from == to {
			return fmt.Errorf("事件 %s 出现自环偏序", from)
		}
		if _, ok := idx[from]; !ok {
			return fmt.Errorf("偏序引用未知事件 %s", from)
		}
		adj[from] = append(adj[from], to)
		return nil
	}

	var spawns []*Event
	byTID := map[string][2]*Event{} // [0]=send [1]=accept
	for i := range s.Events {
		e := &s.Events[i]
		for _, a := range e.After {
			if err := add(a, e.ID); err != nil {
				return nil, nil, err
			}
			explicit[[2]EventID{a, e.ID}] = true
		}
		switch e.Kind {
		case KindSpawn:
			spawns = append(spawns, e)
		case KindDupSend:
			p := byTID[e.TID]
			p[0] = e
			byTID[e.TID] = p
		case KindDupAccept:
			p := byTID[e.TID]
			p[1] = e
			byTID[e.TID] = p
		}
	}

	// 结构边 1：send -> accept。
	for t, p := range byTID {
		if p[0] == nil || p[1] == nil {
			return nil, nil, fmt.Errorf("TID %s 端不完整", t)
		}
		if err := add(p[0].ID, p[1].ID); err != nil {
			return nil, nil, err
		}
	}

	// 结构边 2：spawn(parent->child) -> 该 child 的 inherit。
	var inherits []*Event
	for i := range s.Events {
		if s.Events[i].Kind == KindInherit {
			inherits = append(inherits, &s.Events[i])
		}
	}
	for _, inh := range inherits {
		matched := false
		for _, sp := range spawns {
			if sp.Proc == inh.Proc && sp.Child == inh.Child {
				if err := add(sp.ID, inh.ID); err != nil {
					return nil, nil, err
				}
				matched = true
				break
			}
		}
		if !matched {
			return nil, nil, fmt.Errorf("inherit %s 找不到 %s -> %s 的 spawn", inh.ID, inh.Proc, inh.Child)
		}
	}

	if err := s.checkAcyclic(idx, adj); err != nil {
		return nil, nil, err
	}
	return adj, explicit, nil
}

// checkAcyclic 用 Kahn 算法确认偏序无环，并顺带给出一个稳定的初始就绪集。
func (s *Scenario) checkAcyclic(idx map[EventID]*Event, adj map[EventID][]EventID) error {
	indeg := make(map[EventID]int, len(idx))
	for id := range idx {
		indeg[id] = 0
	}
	for from, tos := range adj {
		for _, to := range tos {
			indeg[to]++
			_ = from
		}
	}
	seen := 0
	queue := make([]EventID, 0, len(idx))
	for id := range idx {
		if indeg[id] == 0 {
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		seen++
		for _, to := range adj[cur] {
			indeg[to]--
			if indeg[to] == 0 {
				queue = append(queue, to)
			}
		}
	}
	if seen != len(idx) {
		return fmt.Errorf("事件偏序存在环（%d/%d 可拓扑化）", seen, len(idx))
	}
	return nil
}

// Groups 按“进程亲缘 + 复制移交”把事件切成互不相连的进程组。
//
// 两个进程若满足任一条件即同组：spawn 父子相连、或同一 TID 的两端相连。
// 不相干进程组之间没有任何共享状态，可独立重算。
func (s *Scenario) Groups() ([][]EventID, map[ProcessID]int) {
	parent := map[ProcessID]ProcessID{}
	var find func(ProcessID) ProcessID
	find = func(p ProcessID) ProcessID {
		root, ok := parent[p]
		if !ok {
			parent[p] = p
			return p
		}
		if root != p {
			parent[p] = find(root)
		}
		return parent[p]
	}
	union := func(a, b ProcessID) {
		// 空 ID 不是真实进程，绝不能参与并查集，否则所有含空字段的事件
		// 会被错误地并到同一个“空进程”根上。
		if a == "" || b == "" {
			return
		}
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[ra] = rb
		}
	}

	procs := map[ProcessID]bool{}
	note := func(p ProcessID) {
		if p != "" {
			procs[p] = true
			find(p)
		}
	}
	// dup 的两端在不同事件上，先按 TID 收集源/目标进程再连通。
	type dupEnds struct{ src, dst ProcessID }
	byTID := map[string]dupEnds{}
	for _, e := range s.Events {
		note(e.Proc)
		note(e.Child)
		note(e.SrcProc)
		note(e.TargetProc)
		switch e.Kind {
		case KindSpawn:
			union(e.Proc, e.Child)
		case KindInherit:
			union(e.Proc, e.Child)
		case KindDupSend:
			d := byTID[e.TID]
			d.src = e.SrcProc
			byTID[e.TID] = d
		case KindDupAccept:
			d := byTID[e.TID]
			d.dst = e.TargetProc
			byTID[e.TID] = d
		}
	}
	for _, d := range byTID {
		union(d.src, d.dst)
	}

	rootGroup := map[ProcessID]int{}
	groups := [][]EventID{}
	procGroup := map[ProcessID]int{}
	for i := range s.Events {
		e := &s.Events[i]
		root := find(e.Proc)
		g, ok := rootGroup[root]
		if !ok {
			g = len(groups)
			rootGroup[root] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], e.ID)
		procGroup[e.Proc] = g
		if e.Child != "" {
			procGroup[e.Child] = g
		}
		if e.TargetProc != "" {
			procGroup[e.TargetProc] = g
		}
		if e.SrcProc != "" {
			procGroup[e.SrcProc] = g
		}
	}
	return groups, procGroup
}
